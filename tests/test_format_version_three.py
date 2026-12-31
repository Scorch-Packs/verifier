# -*- coding: utf-8 -*-
"""SPEC 1.4 §6.2b — entry format 3: coarse statistics and the company line.

The preimage vectors are hand-assembled against ``hashlib``/``struct`` rather
than taken from the encoder, so the two can disagree — the same discipline every
vector in this suite follows.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import verifier  # noqa: E402
from tests.fixtures import unwrapped  # noqa: E402
from verifier.commitment import (  # noqa: E402
    COMMITMENT_VERSIONS,
    holder_commitment,
)
from verifier.report import CapabilityError, LIMITS, Report  # noqa: E402
from verifier.chain import (  # noqa: E402
    COARSENING_K,
    COARSE_SENTINEL,
    ENTRY_FORMAT_VERSIONS,
    FIRST_COARSE_STATS_VERSION,
    MalformedEntry,
    check_coherence,
    TierStat,
    entry_hash,
    parse_entry,
    verify_chain,
)


def u32(n):
    return struct.pack(">I", n)


def u64(n):
    return struct.pack(">Q", n)


def lp(b):
    return u32(len(b)) + b


def v3_document(tier_stats=None, **over):
    stats = (
        tier_stats
        if tier_stats is not None
        else [
            {"tier": "common", "cards": 9, "distinctHolders": 4, "topHolderCards": 5, "companyCards": 2},
            {"tier": "chase", "cards": 3, "distinctHolders": 0, "topHolderCards": 0, "companyCards": 1},
        ]
    )
    document = {
        "seq": 7,
        "prevEntryHash": "cd" * 32,
        "merkleRoot": "ab" * 32,
        # sum(cards) == leafCount is a coherence rule; derive it so a fixture
        # cannot fail the wrong check by accident.
        "leafCount": sum(s["cards"] for s in stats),
        "salt": "05" * 20,
        "publishedAt": 1788321906789,
        "formatVersion": 3,
        "entryType": "daily_root",
        "correctsSeq": 0,
        "correctionReason": "",
        "tierStats": stats,
        "entryHash": "00" * 32,
    }
    document.update(over)
    return document


class TestTheV3Preimage(unittest.TestCase):
    def test_the_constants_are_the_format(self):
        # (1, 2, 3) until SPEC 1.7 added entry format 4, and (1, 2, 3, 4) until
        # SPEC 1.18 added entry format 5, and (1, 2, 3, 4, 5) until SPEC 1.23 added
        # entry format 6.
        self.assertEqual(ENTRY_FORMAT_VERSIONS, (1, 2, 3, 4, 5, 6))
        self.assertEqual(FIRST_COARSE_STATS_VERSION, 3)
        self.assertEqual(COARSENING_K, 3)
        self.assertEqual(COARSE_SENTINEL, 0)

    def test_the_v3_hash_from_first_principles(self):
        """The whole preimage hand-built from §6.3's listing — including the
        fifth u64 per tier — and hashed with hashlib alone.

        The expected value doubles as the CROSS-IMPLEMENTATION vector: the
        TypeScript encoder produced this exact hash for this exact document on
        2026-08-22, so three constructions agree — the spec prose, this
        hand-assembly, and the platform.
        """
        preimage = (
            b"scorch:entry:v1"
            + bytes.fromhex("cd" * 32)
            + bytes.fromhex("ab" * 32)
            + u64(7)
            + u64(1788321906789)
            + u64(12)
            + u32(3)
            + struct.pack(">B", 0)
            + u64(0)
            + u32(0)  # empty correctionReason
            + lp(bytes.fromhex("05" * 20))
            + u32(2)
            + lp(b"common") + u64(9) + u64(4) + u64(5) + u64(2)
            + lp(b"chase") + u64(3) + u64(0) + u64(0) + u64(1)
        )
        expected = hashlib.sha256(preimage).hexdigest()
        self.assertEqual(
            expected,
            "f0407d52a50a19431193971869a6403477b8e71c7d1e94b16b32d5a7feaf0eaa",
        )
        self.assertEqual(entry_hash(parse_entry(v3_document())), expected)

    def test_dropping_companyCards_from_the_bytes_changes_the_hash(self):
        with_two = entry_hash(parse_entry(v3_document(
            tier_stats=[{"tier": "chase", "cards": 5, "distinctHolders": 3,
                         "topHolderCards": 3, "companyCards": 2}])))
        with_zero = entry_hash(parse_entry(v3_document(
            tier_stats=[{"tier": "chase", "cards": 5, "distinctHolders": 3,
                         "topHolderCards": 3, "companyCards": 0}])))
        self.assertNotEqual(with_two, with_zero)


class TestTheCoarseningRules(unittest.TestCase):
    def _hash(self, stats):
        return entry_hash(parse_entry(v3_document(tier_stats=stats)))

    def test_the_sentinel_pair_is_joint_or_refused(self):
        with self.assertRaises(MalformedEntry) as caught:
            self._hash([{"tier": "chase", "cards": 5, "distinctHolders": 0,
                         "topHolderCards": 4, "companyCards": 0}])
        self.assertIn("joint", str(caught.exception))

    def test_an_exact_count_below_k_is_refused(self):
        for below in (1, 2):
            with self.assertRaises(MalformedEntry) as caught:
                self._hash([{"tier": "chase", "cards": 5, "distinctHolders": below,
                             "topHolderCards": 1, "companyCards": 0}])
            self.assertIn("sentinel", str(caught.exception))

    def test_companyCards_is_required_at_3_and_refused_below(self):
        with self.assertRaises(Exception):
            parse_entry(v3_document(tier_stats=[
                {"tier": "chase", "cards": 5, "distinctHolders": 3, "topHolderCards": 3}]))
        with self.assertRaises(Exception):
            parse_entry(v3_document(formatVersion=2, tierStats=[
                {"tier": "chase", "cards": 5, "distinctHolders": 3,
                 "topHolderCards": 3, "companyCards": 1}]))

    def test_companyCards_is_required_by_COHERENCE_not_only_by_the_parser(self):
        """The parser requires the member at format 3, so a JSON document can
        never reach coherence without it — but an Entry can be CONSTRUCTED
        (spec vectors do), and a mutation showed that disabling the coherence
        check alone left every test green. The rule must hold at both layers
        or a programmatic caller hashes a tuple the format does not define."""
        from verifier.chain import Entry
        entry = parse_entry(v3_document())
        stripped = tuple(
            TierStat(tier=s.tier, cards=s.cards, distinct_holders=s.distinct_holders,
                     top_holder_cards=s.top_holder_cards, company_cards=None)
            for s in entry.tier_stats
        )
        import dataclasses
        broken = dataclasses.replace(entry, tier_stats=stripped)
        with self.assertRaises(MalformedEntry) as caught:
            entry_hash(broken)
        self.assertIn("companyCards", str(caught.exception))

    def test_companyCards_is_bounded_by_cards(self):
        with self.assertRaises(MalformedEntry) as caught:
            self._hash([{"tier": "chase", "cards": 5, "distinctHolders": 3,
                         "topHolderCards": 3, "companyCards": 6}])
        self.assertIn("companyCards", str(caught.exception))

    def test_the_sentinel_hashes_and_verifies(self):
        document = v3_document(tier_stats=[
            {"tier": "legend", "cards": 3, "distinctHolders": 0,
             "topHolderCards": 0, "companyCards": 3}])
        document["prevEntryHash"] = None
        document["seq"] = 1
        document["entryHash"] = entry_hash(parse_entry(document))
        verdict = verify_chain([parse_entry(document)])
        self.assertEqual([p.render() for p in verdict.problems], [])
        self.assertTrue(verdict.ok)

    def test_describe_renders_the_bucket_at_format_3_and_ONLY_at_format_3(self):
        """Round one: describe() branded ANY (0,0) pair coarse, version-blind —
        including entries of formats this build says it cannot read, under the
        report's own "printed as received" promise. §6.2b: above format 3 the
        sentinel means whatever THAT format says. So the wording is gated on
        the version the caller passes, and the default (2) is the OLD
        semantics, where 0-0 is just numbers."""
        stat = TierStat(tier="chase", cards=3, distinct_holders=0,
                        top_holder_cards=0, company_cards=1)
        at3 = stat.describe(3)
        self.assertIn("fewer than 3", at3)
        self.assertIn("company holds 1", at3)
        self.assertNotIn("0 distinct holder", at3)
        # An unimplemented format prints the numbers AS RECEIVED — no format-3
        # semantics imposed on a format this build disclaims knowledge of.
        at4 = stat.describe(4)
        self.assertIn("0 distinct holder(s)", at4)
        self.assertNotIn("fewer than", at4)
        self.assertNotIn("coarse", at4)


class TestTheReportPrintsUnimplementedStatsAsReceived(unittest.TestCase):
    def test_a_format_4_sentinel_pair_is_not_branded_coarse_in_the_report(self):
        """A mutation found the call site untested: describe() was fixed to take the
        version, and mutating the REPORT to pass a hardcoded 3 left every test
        green. The report's own sentence beside these numbers is "printed as
        received and NOTHING about them was checked" — so the rendered report,
        not just the method, must keep format-3 wording off a format-4 entry."""
        import json
        from verifier.__main__ import verify_artifacts
        from verifier.fetch import ArtifactSet, LoadedDocument

        document = v3_document(formatVersion=4, tierStats=[
            {"tier": "chase", "cards": 3, "distinctHolders": 0,
             "topHolderCards": 0, "companyCards": 0}])
        payload = {"entriesFormatVersion": 1, "count": 1, "entries": [document]}
        raw = json.dumps(payload).encode("utf-8")
        report = verify_artifacts(ArtifactSet(
            description="test",
            entries=LoadedDocument(origin="entries.json", raw=raw, parsed=payload),
        ))
        text = unwrapped(report.render())
        # Format 4 is defined since SPEC 1.7, and a daily_root is registered there
        # and not implemented: still unreadable, now at the TYPE gate.
        self.assertIn("does not implement entry type 'daily_root' at entry format 4", text)
        self.assertIn("0 distinct holder(s)", text)
        self.assertNotIn("fewer than 3 customer holder(s)", text)


class TestUnimplementedFormatsParsePermissively(unittest.TestCase):
    def test_a_format_4_entry_with_unknown_members_still_parses(self):
        """§0.3 at the parser: this build cannot know the member set of a format
        it does not implement, so it must not refuse one — the version gate
        refuses to HASH it, and the statistics are only printed as received."""
        entry = parse_entry(v3_document(formatVersion=4, tierStats=[
            {"tier": "chase", "cards": 5, "distinctHolders": 1,
             "topHolderCards": 5, "companyCards": 0, "futureMember": 9}]))
        self.assertEqual(entry.format_version, 4)
        verdict = verify_chain([entry])
        rendered = " ".join(p.render() for p in verdict.problems)
        # SPEC 1.7: a format-4 daily_root is a registered type this build does
        # not implement, so the TYPE gate answers, and still not "malformed".
        self.assertIn("does not implement entry type 'daily_root' at entry format 4", rendered)
        self.assertNotIn("malformed", rendered)


class TestFormatThreeCommitmentIsDerivable(unittest.TestCase):
    """**The most consequential thing an early review found.**

    The commit that added format 3 extended ``ENTRY_FORMAT_VERSIONS`` and
    ``LEAF_FORMAT_VERSIONS`` and left ``COMMITMENT_VERSIONS`` at ``(1, 2)`` — the
    fix landing where the defect was noticed. A later commit then edited README,
    ``__init__`` and ``--help`` to say "formats 1, 2 and 3 are all implemented"
    over a build that raised ``CapabilityError`` on every v3 commitment.

    **The cost was C5.** The disclosed-holdings check recomputes commitments from the published
    verification ids — so
    against a live all-v3 log the published verifier would have reported
    ``C5 NOT_EXERCISED`` on every entry, from the artifact whose README said
    format 3 was implemented.
    """

    SALT = bytes(32)
    VID = "22222222-2222-2222-2222-222222222222"
    EDITION = "11111111-1111-1111-1111-111111111111"

    def test_v3_derives_and_is_byte_identical_to_v2(self):
        # SPEC 4: "formatVersion 2 and 3 - PER CARD. (3 changed the entry's
        # statistics, not this.)" Equality IS the specified behaviour, not a
        # coincidence worth asserting loosely.
        self.assertEqual(
            holder_commitment(3, self.VID, self.SALT, self.EDITION, 7),
            holder_commitment(2, self.VID, self.SALT, self.EDITION, 7),
        )

    def test_three_is_in_COMMITMENT_VERSIONS(self):
        self.assertIn(3, COMMITMENT_VERSIONS)

    def test_every_entry_format_can_have_its_commitment_derived(self):
        """The two sets must not drift apart again.

        This is the assertion the defect would have failed: an entry format this
        build accepts and whose commitment it cannot derive is a build that
        reports a capability failure on a log it otherwise reads fine.
        """
        for version in ENTRY_FORMAT_VERSIONS:
            self.assertIn(version, COMMITMENT_VERSIONS, "entry format %d" % version)

    def test_a_future_format_is_still_refused(self):
        """Not `>= 2`. An open-ended test would claim every future format for
        the v2 construction, which is the "version read from the build where a
        set was meant" defect this project has fixed four times.

        4 -> 5 when SPEC 1.7 defined format 4. Format 4 itself answers only for
        a type §0.3's table gives a row — card_issuance — and refuses without
        one, because it also registers draw types no row covers."""
        with self.assertRaises(CapabilityError):
            holder_commitment(5, self.VID, self.SALT, self.EDITION, 7)
        with self.assertRaises(CapabilityError):
            holder_commitment(4, self.VID, self.SALT, self.EDITION, 7)
        with self.assertRaises(CapabilityError):
            holder_commitment(4, self.VID, self.SALT, self.EDITION, 7, entry_type="draw_open")
        self.assertEqual(
            holder_commitment(4, self.VID, self.SALT, self.EDITION, 7, entry_type="card_issuance"),
            holder_commitment(3, self.VID, self.SALT, self.EDITION, 7),
        )


class TestThePackageDoesNotRestateItsOwnVersions(unittest.TestCase):
    """``verifier/__init__.py`` carried a SECOND copy of both constants and both
    were stale: ``SPEC_VERSION = "1.2"`` while the banner printed 1.4, and
    ``ENTRY_FORMAT_VERSIONS = (1, 2)`` while ``chain``'s said ``(1, 2, 3)``.

    This is a public MIT library and those constants are its self-declaration,
    so a consumer importing the obvious name was told a v3 entry is unreadable
    by a build that reads it fine. They are re-exports now, not values."""

    def test_entry_formats_are_the_same_object_as_chains(self):
        self.assertIs(verifier.ENTRY_FORMAT_VERSIONS, ENTRY_FORMAT_VERSIONS)

    def test_the_declared_spec_version_is_the_one_SPEC_md_declares(self):
        """**This assertion was tautological in its first draft and a mutation
        caught it**, which is the whole reason to run one.

        It read ``assertIn("SPEC %s" % verifier.SPEC_VERSION, banner)`` — and the
        banner INTERPOLATES that same constant, so the two agreed by
        construction. Setting ``SPEC_VERSION`` back to the stale "1.2" left the
        test green: a guard with no path to red, guarding the exact constant
        that had just been found stale.

        The invariant that actually matters is against an INDEPENDENT source:
        the package's declared version must equal the version ``SPEC.md`` itself
        declares in its own header. Nothing interpolates that.

        **SPEC 1.7 was written ahead of its implementation, and the invariant is
        now one-sided.** A specification may lead the package that implements it
        and may never trail it, and a gap between them is declared in README in
        words rather than left for a reader to infer from two numbers. While they
        differ, the banner must name the version the package implements and must
        not name the document's: a package printing a version it does not
        implement is the self-declaration defect this class exists for."""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with io.open(os.path.join(root, "SPEC.md"), encoding="utf-8") as handle:
            spec = handle.read()
        declared = re.search(r"^\*\*Version:\*\* ([0-9]+\.[0-9]+)", spec, re.M)
        self.assertIsNotNone(declared, "SPEC.md has no '**Version:** N.N' header to pin against")
        document = declared.group(1)
        implemented = verifier.SPEC_VERSION

        def as_tuple(version):
            return tuple(int(part) for part in version.split("."))

        self.assertLessEqual(as_tuple(implemented), as_tuple(document))
        banner = Report(source="x").render().splitlines()[1]
        if implemented == document:
            # The banner really does carry it, which is a separate claim.
            self.assertIn("SPEC " + document, banner)
        else:
            with io.open(os.path.join(root, "README.md"), encoding="utf-8") as handle:
                readme = handle.read()
            self.assertIn(
                "This implementation conforms to %s, not %s" % (implemented, document),
                readme,
                "SPEC.md is %s and the package implements %s, and README does not say so"
                % (document, implemented),
            )
            self.assertIn("SPEC " + implemented, banner)
            self.assertNotIn("SPEC " + document, banner)

    def test_the_banner_enumerates_exactly_the_implemented_formats(self):
        """The banner's format list is still a literal, because ``report`` has no
        intra-package imports and must not gain one. A literal that cannot drift
        unnoticed is acceptable; one that can is not — so this pins it."""
        banner = Report(source="x").render().splitlines()[1]
        for version in ENTRY_FORMAT_VERSIONS:
            self.assertIn(str(version), banner)
        # "4" until SPEC 1.7 implemented format 4: the first format NOT
        # implemented must not appear, whichever that is.
        self.assertNotIn(str(max(ENTRY_FORMAT_VERSIONS) + 1), banner.split("formats")[1])


class TestLimitSixHasAnAnswerForFormatThree(unittest.TestCase):
    """SPEC 11.6 and report.py's limit 6 defined linkability for formatVersion 2
    and 1 and had no case for 3 — the only format Scorch will publish. The
    round-one commit message SAID it had fixed this; the commit's only SPEC
    hunks were 6.2 and limit 13, and 11.6 was never touched."""

    def test_the_limits_text_covers_format_three(self):
        # Selected by its own number, never by list index: LIMITS is 0-indexed
        # and the limits are 1-numbered, so LIMITS[6] is limit SEVEN. The first
        # draft of this test asserted against limit 7 and failed for the right
        # reason by luck rather than by design.
        text = " ".join(
            next(t for t in LIMITS if t.lstrip().startswith("6.")).split()
        )
        self.assertIn("formatVersion 2 AND 3", text)
        self.assertNotIn("the two versions say opposite things", text)


class TestNothingRestatesTheSpecVersion(unittest.TestCase):
    """**Round three: round two fixed two copies of the version string and left
    four more.**

    Round two's commit message said ``SPEC_VERSION`` had been moved into one
    place "so two copies could not disagree". Those two could not — and four
    others could, and did: README's conformance heading, this package's own
    docstring, the argparse ``--help`` text, and the User-Agent this program
    SENDS TO SCORCH'S ORIGIN, all still reading 1.4 after the bump to 1.5.

    **So this pins the class rather than the instances.** Every Python source in
    the package must obtain the version from ``SPEC_VERSION`` rather than spell
    it, and the two Markdown files, which cannot interpolate, are pinned
    individually. A fifth copy fails here on the day it is written rather than
    two rounds later.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    VERSION_RE = re.compile(r"SPEC[ _]?v?\.?\s*([0-9]+\.[0-9]+)", re.I)

    def _python_sources(self):
        pkg = os.path.join(self.ROOT, "verifier")
        for name in sorted(os.listdir(pkg)):
            if name.endswith(".py"):
                with io.open(os.path.join(pkg, name), encoding="utf-8") as handle:
                    yield name, handle.read()

    def test_no_python_source_spells_the_current_spec_version(self):
        offenders = []
        for name, text in self._python_sources():
            for line_no, line in enumerate(text.splitlines(), 1):
                for found in self.VERSION_RE.finditer(line):
                    # A HISTORICAL reference is legitimate prose and must NOT be
                    # rewritten by a version bump: "reported an honest v2 entry
                    # as an integrity failure until SPEC 1.2" is a fact about the
                    # past. Only a claim that reads as the CURRENT version can
                    # go stale, so only those are offenders.
                    if found.group(1) != verifier.SPEC_VERSION:
                        continue
                    offenders.append("%s:%d: %s" % (name, line_no, line.strip()))
        self.assertEqual(
            offenders,
            [],
            "these spell the current SPEC version instead of interpolating "
            "SPEC_VERSION, so the next bump leaves them stale: " + " | ".join(offenders),
        )

    def test_the_markdown_files_declare_the_same_version(self):
        """The Markdown files cannot interpolate, so they are pinned here.

        **Round four: the first version of this pin had a hole in the very file
        its commit named.** Its alternatives were ``**Version:** N``,
        ``version **N`` and ``against SPEC N`` — and README's table row reads
        ``**version 1.5**``, with the asterisks BEFORE the word, so the middle
        alternative matched nothing anywhere and that declaration went unpinned.
        A guard written to stop a version going stale in five places could see
        one of them.

        **The COUNT assertion below is the part that would have caught it**, and
        it is the reason this test is not just a stricter regex. Matching zero
        sites and matching every site both produce "all matches equal
        SPEC_VERSION" — an empty set satisfies a universal claim. Requiring the
        known number of declarations per file turns a silently-narrowed pattern
        into a red test, which is the failure mode this whole class of guard
        keeps producing.
        """
        pattern = re.compile(
            r"(?:\*\*Version:\*\*\s*|\*\*version\s+|version\s+\*\*|against SPEC\s+)"
            r"([0-9]+\.[0-9]+)"
        )
        # **Two versions are declared, and since SPEC 1.7 they may differ**: the
        # DOCUMENT's — SPEC.md's header, and README's table row, which describes
        # SPEC.md — and the IMPLEMENTATION's — IMPLEMENTATION.md's heading, which
        # describes this package. Each site is pinned to the one it describes, in
        # file order, and the count stays: an empty set still satisfies a
        # universal claim. The document's version is read from its own header;
        # the other test in this class pins it against SPEC_VERSION from below.
        with io.open(os.path.join(self.ROOT, "SPEC.md"), encoding="utf-8") as handle:
            document = re.search(r"^\*\*Version:\*\* ([0-9]+\.[0-9]+)", handle.read(), re.M)
        self.assertIsNotNone(document, "SPEC.md has no '**Version:** N.N' header")
        document = document.group(1)
        expected_sites = {
            "SPEC.md": [document],
            "README.md": [document],
            "IMPLEMENTATION.md": [verifier.SPEC_VERSION],
        }
        for filename, expected in expected_sites.items():
            with io.open(os.path.join(self.ROOT, filename), encoding="utf-8") as handle:
                text = handle.read()
            found = [m.group(1) for m in pattern.finditer(text)]
            self.assertEqual(
                len(found),
                len(expected),
                "%s: the pin matched %d declaration(s), expected %d — a pattern that "
                "stops matching a site is indistinguishable from a file with no stale "
                "versions in it" % (filename, len(found), len(expected)),
            )
            self.assertEqual(
                found,
                expected,
                "%s declares %s; the document is %s and SPEC_VERSION is %s"
                % (filename, found, document, verifier.SPEC_VERSION),
            )


class TestLimitThirteenNamesTheRulesThatActuallyRan(unittest.TestCase):
    """**Rounds three and four, and the second pass had to undo the first.**

    Round three found ``LIMITS[13]`` enumerating §6.2a's rules unconditionally
    and naming ``1 <= topHolderCards <= cards`` — which a COARSENED tier never
    evaluates, because the sentinel requires ``topHolderCards == 0``. Round
    three's correction then said format 3 applies §6.2b's rules *instead*, which
    is the mirror-image falsehood: ``check_tier_stats`` applies the exact bound
    to every tier published EXACT at format 3, and only a coarsened tier escapes
    it. **The round-three refuter said so, in a parenthetical, and the fix was
    written anyway** — the check reported something and it was triaged into a
    qualification instead of acted on.

    **So the behavioural tests below came first and the wording tests follow
    them.** Round four's finding was not only that the prose was wrong: it was
    that three tests pinned the PROSE and nothing pinned it to
    ``check_tier_stats``. A test that asserts a sentence about behaviour, and
    never the behaviour, cannot notice the sentence going wrong.
    """

    SALT = "aa" * 32

    def _entry(self, stats, version=3):
        # leafCount must equal sum(cards) or §6.2a refuses the entry before the
        # rules under test are reached — which would make the positive case pass
        # for the wrong reason and the negative cases raise the wrong error.
        return v3_document(
            formatVersion=version,
            tierStats=stats,
            leafCount=sum(s["cards"] for s in stats),
        )

    def _limit(self, number):
        return " ".join(
            next(t for t in LIMITS if t.lstrip().startswith("%d." % number)).split()
        )

    # -- what the code actually does ---------------------------------------

    def test_format_three_DOES_apply_the_exact_bound_to_an_exact_tier(self):
        """The claim limit 13 got wrong in both directions. An exact tier at
        format 3 with topHolderCards above cards must still be refused."""
        with self.assertRaises(MalformedEntry) as caught:
            check_coherence(parse_entry(self._entry([{
                "tier": "chase", "cards": 5, "distinctHolders": 4,
                "topHolderCards": 9, "companyCards": 0,
            }])))
        self.assertIn("topHolderCards", str(caught.exception))

    def test_format_three_does_NOT_apply_the_exact_bound_to_a_coarsened_tier(self):
        """The other half: a coarsened tier carries topHolderCards 0, which the
        exact bound would reject. It is accepted."""
        entry = parse_entry(self._entry([{
            "tier": "chase", "cards": 5, "distinctHolders": COARSE_SENTINEL,
            "topHolderCards": COARSE_SENTINEL, "companyCards": 0,
        }]))
        check_coherence(entry)  # must NOT raise
        self.assertEqual(entry.tier_stats[0].top_holder_cards, 0)

    def test_format_three_refuses_a_half_sentinel(self):
        with self.assertRaises(MalformedEntry):
            check_coherence(parse_entry(self._entry([{
                "tier": "chase", "cards": 5, "distinctHolders": COARSE_SENTINEL,
                "topHolderCards": 5, "companyCards": 0,
            }])))

    def test_format_three_refuses_an_exact_count_below_k(self):
        with self.assertRaises(MalformedEntry):
            check_coherence(parse_entry(self._entry([{
                "tier": "chase", "cards": 5, "distinctHolders": COARSENING_K - 1,
                "topHolderCards": 2, "companyCards": 0,
            }])))

    # -- and that the printed limit says so --------------------------------

    def test_limit_thirteen_says_the_bound_applies_to_EXACT_tiers(self):
        text = self._limit(13)
        self.assertIn("on every tier published EXACT", text)
        # The over-correction, named so it cannot come back quietly.
        self.assertNotIn("coarsening rules instead", text)

    def test_limit_thirteen_names_the_format_three_rules_as_ADDITIONAL(self):
        text = self._limit(13)
        self.assertIn("apply IN ADDITION", text)
        for phrase in ("joint sentinel", "below k=3", "companyCards <= cards"):
            self.assertIn(phrase, text, "limit 13 does not name: " + phrase)

    def test_the_per_entry_note_and_limit_thirteen_agree(self):
        """One program, two published statements about which checks ran. Round
        three found them disagreeing; this pins them together.

        **Round five: the first version of this test could not fail, and its
        name was a lie about what it read.** It asserted that the strings
        ``"IN ADDITION"`` and ``"published"`` appear in ``__main__.py`` — the
        second matches that file in a dozen unrelated places — and it never
        opened ``LIMITS`` at all, so "the per-entry note and limit thirteen
        agree" was a claim the test made and did not check.

        It now extracts the CLAIM SET from each surface and compares the two:
        which rules each says are unconditional, which it attaches to an exact
        tier, and which to format 3. A disagreement between them fails
        regardless of how either is worded.
        """
        path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "verifier", "__main__.py",
        )
        with io.open(path, encoding="utf-8") as handle:
            note_source = handle.read()
        start = note_source.index("This program checked their internal coherence only")
        # The note is built from adjacent string literals, so the SOURCE carries
        # quote marks where the runtime value has nothing. Dropping them is what
        # turns the concatenation back into the sentence a reader sees — without
        # it, a phrase spanning a line break ("...published " "EXACT...") reads
        # as absent and the comparison below fires on a difference that does not
        # exist. Caught on this test's first run.
        # **Bounded at the `else:`, and round six measured why.** A fixed
        # 900-character window runs 537 characters to the else and then swallows
        # 363 characters of the MUTUALLY EXCLUSIVE branch — the text printed
        # when the format is NOT implemented. The claim set below was being
        # drawn from two contradictory surfaces at once, and `len(note) > 200`
        # passed on the contamination alone. An anti-vacuity check that a
        # too-wide slice satisfies is not an anti-vacuity check.
        segment = note_source[start:]
        segment = segment[: segment.index("else:")]
        note = " ".join(segment.replace('"', "").split())
        limit = self._limit(13)

        # Each claim is (what to look for in the note, what to look for in the
        # limit). Both surfaces must make the claim, or neither.
        claims = [
            ("sum(cards) == leafCount", "sum(cards) == leafCount"),
            ("distinctHolders <= cards", "distinctHolders <= cards"),
            ("published EXACT", "published EXACT"),
            ("IN ADDITION", "IN ADDITION"),
            ("joint sentinel", "joint sentinel"),
            ("k=3", "k=3"),
        ]
        for in_note, in_limit in claims:
            self.assertEqual(
                in_note in note,
                in_limit in limit,
                "the per-entry note and limit 13 disagree about %r — note=%s limit=%s"
                % (in_note, in_note in note, in_limit in limit),
            )

        # And neither may carry the over-correction round four removed.
        for surface, text in (("per-entry note", note), ("limit 13", limit)):
            self.assertNotIn("coarsening rules instead", text, surface)

        # The extraction itself has to be load-bearing: if the slice above ever
        # stops finding the note, every claim comparison becomes False == False
        # and the test passes over nothing. This is the empty-set hazard the
        # Markdown pin was fixed for two findings ago, in a different shape.
        self.assertIn("internal coherence only", note)
        self.assertGreater(len(note), 200)


class TestSpecSectionElevenRendersTheNumbersItCites(unittest.TestCase):
    """**Round six. §11's list was authored 1..11, then 13, then 12.**

    CommonMark renumbers an ordered list sequentially and ignores the authored
    digits, so the item written ``13.`` rendered as **12** and the one written
    ``12.`` rendered as **13**. Every cross-reference into §11 — README's
    ``§11.13`` row, this package's printed "limit 13", the platform's
    ``/transparency`` copy — named a number no reader of the rendered
    specification would see against that text.

    **The claim that found this lost its refuter to a connection failure and was
    dropped from the round's tally**, so it survived only because dropped claims
    were checked by hand rather than treated as refuted.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def test_the_limits_list_is_authored_in_ascending_order(self):
        with io.open(os.path.join(self.ROOT, "SPEC.md"), encoding="utf-8") as handle:
            spec = handle.read()
        start = spec.index("\n## 11.")
        end = spec.index("\n## 12.", start)
        numbers = [int(m) for m in re.findall(r"^(\d+)\. \*\*", spec[start:end], re.M)]
        self.assertGreater(len(numbers), 5, "the limit list was not found — the anchors moved")
        self.assertEqual(
            numbers,
            sorted(numbers),
            "SPEC §11's limits are authored out of order %r. A Markdown renderer "
            "ignores these digits and numbers the list sequentially, so an "
            "out-of-order source makes the RENDERED numbers disagree with every "
            "citation of them." % (numbers,),
        )
        self.assertEqual(
            numbers,
            list(range(1, len(numbers) + 1)),
            "the limits must be a contiguous 1..N or the rendered numbers drift "
            "from the authored ones: %r" % (numbers,),
        )


class TestReadmeAndSpecAgreeOnTheEntryFieldCount(unittest.TestCase):
    """**Round seven.** SPEC §8 step 6's MUST went from "eleven fields" to
    "twelve" in round six, and README's conformance row still read *"twelve
    fields at v2, not §8's stated eleven"* — asserting a discrepancy the same
    round had removed, in the file a stranger reads to decide whether the
    implementation and the specification agree.

    **Nothing coupled the two, which is why the count could drift.** The version
    guard pins version declarations and the §11 guard reads only §11. This pins
    the number to the SHAPE §8 actually draws, so neither document can be
    corrected alone and neither can drift from the JSON.
    """

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    WORDS = {
        "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    }

    def _read(self, name):
        with io.open(os.path.join(self.ROOT, name), encoding="utf-8") as handle:
            return handle.read()

    def _members_of_the_entry_shape(self, spec):
        """Count the members §8 DRAWS, from the document itself."""
        start = spec.index('"entry": {') + len('"entry": {')
        names = []
        depth = 1
        i = start
        while i < len(spec) and depth > 0:
            ch = spec[i]
            if ch in "{[":
                depth += 1
            elif ch in "}]":
                depth -= 1
            elif ch == '"' and depth == 1:
                # A member of the ENTRY object itself. Anything deeper belongs
                # to `tierStats`, whose five members are not fields of the entry
                # — counting them was this helper's first bug, and it reported
                # seventeen.
                match = re.match(r'"([A-Za-z]+)":', spec[i:])
                if match and match.group(1) not in names:
                    names.append(match.group(1))
            i += 1
        return names

    def _members_only_at_format_4(self, spec):
        """The members §8's shape marks as existing at format 4 — and, since SPEC
        1.18, at format 5, whose entry is format 4's member for member — and at
        no format below."""
        start = spec.index('"entry": {')
        end = spec.index('"leaf": {', start)
        # "4 and 5 only" until SPEC 1.23 defined format 6, whose entry carries the
        # member too.
        return re.findall(
            r'"([A-Za-z]+)": [^\n]*// formatVersion 4, 5 and 6 only', spec[start:end]
        )

    def _members_only_at_format_6(self, spec):
        """The members section 8's shape marks as existing at format 6 and at no
        format below (SPEC 1.23: ``supplyTag``)."""
        start = spec.index('"entry": {')
        end = spec.index('"leaf": {', start)
        return re.findall(
            r'"([A-Za-z]+)": [^\n]*// formatVersion 6 only', spec[start:end]
        )

    def test_step_six_names_the_number_of_members_the_shape_draws(self):
        """**SPEC 1.7 made the count depend on the format**, because format 4 adds
        one member (``drawOpenSeq``) that formats 1-3 do not have. So step 6 now
        names two numbers, and each is pinned: the format-4 count to every member
        the shape draws, and the earlier one to the shape without the members it
        marks as format-4-only. A single number would be wrong at one format or
        the other, which is the drift this class was written against."""
        spec = self._read("SPEC.md")
        members = self._members_of_the_entry_shape(spec)
        only_at_4 = self._members_only_at_format_4(spec)
        self.assertEqual(only_at_4, ["drawOpenSeq"])
        self.assertIn("drawOpenSeq", members)
        # "at format 4" until SPEC 1.18 added format 5, whose entry carries the
        # same thirteen members.
        # **And SPEC 1.23 made it three numbers**: format 6 adds ``supplyTag``, so
        # the shape draws one member more than formats 4 and 5 carry. Each count
        # is pinned to the shape less the members it marks as later ones.
        only_at_6 = self._members_only_at_format_6(spec)
        self.assertEqual(only_at_6, ["supplyTag"])
        self.assertIn("supplyTag", members)
        step6 = re.search(
            r"— (\w+) at formats 1, 2 and 3, (\w+) at formats 4\s+and 5,[^;]*?and (\w+) at format 6",
            spec,
            re.S,
        )
        self.assertIsNotNone(step6, "§8 step 6's field-count MUST was not found")
        below, at_four, at_six = (self.WORDS.get(word) for word in step6.groups())
        self.assertIsNotNone(below, "unrecognised number word: %r" % step6.group(1))
        self.assertIsNotNone(at_four, "unrecognised number word: %r" % step6.group(2))
        self.assertIsNotNone(at_six, "unrecognised number word: %r" % step6.group(3))
        self.assertEqual(
            at_six,
            len(members),
            "§8 step 6 says %s fields at format 6; the entry shape §8 draws has %d: %r"
            % (step6.group(3), len(members), members),
        )
        self.assertEqual(
            at_four,
            len(members) - len(only_at_6),
            "§8 step 6 says %s fields at formats 4 and 5; the shape without %r has %d"
            % (step6.group(2), only_at_6, len(members) - len(only_at_6)),
        )
        self.assertEqual(
            below,
            len(members) - len(only_at_6) - len(only_at_4),
            "§8 step 6 says %s fields at formats 1-3; the shape without %r has %d"
            % (step6.group(1), only_at_4 + only_at_6, len(members) - len(only_at_6) - len(only_at_4)),
        )

    def test_readme_does_not_claim_a_discrepancy_with_step_six(self):
        readme = self._read("IMPLEMENTATION.md")
        row = next(l for l in readme.splitlines() if l.startswith("| §8's six steps"))
        # **The row's LIVE claim is everything before its historical aside.**
        # This file records corrections in place rather than deleting them, so a
        # row that says "this read X until 1.6" legitimately contains X. A guard
        # that cannot tell a quoted past claim from a present one fires on the
        # correction — which is what it did on its first run, against the very
        # edit that fixed the defect it was written for.
        live = row.split("*(")[0]
        self.assertNotIn(
            "not §8's stated",
            live,
            "IMPLEMENTATION.md's §8 row asserts the implementation and the specification "
            "disagree about the field count. They agree; the row is stale.",
        )


class TestEveryPrintedLimitCoversTheNewestFormat(unittest.TestCase):
    """**Round eight, and this guard exists because the last one was scoped to a
    single instance of a class.**

    Rounds three to five chased one sentence — *"linkability depends on the
    entry's formatVersion, and the two versions say opposite things"* — across
    five sites. Round three fixed limit 6 and wrote
    ``TestLimitSixHasAnAnswerForFormatThree`` for it. **Limit 7, one entry later
    in the same array, enumerated the same two versions and stopped** — and the
    printed output routes the reader from limit 6 straight into it. That guard's
    own comment records that its first draft asserted against limit 7 "and
    failed for the right reason by luck rather than by design": the information
    was in hand and the guard was narrowed instead of widened.

    **So the rule is over the whole array, not over one entry.** Any limit that
    talks about ``formatVersion`` at all must account for the newest format this
    build implements. That is checkable, it generalises to format 4, and it
    would have caught both instances on the day each was written.
    """

    #: A version number is only a version number where a version WORD introduces
    #: it. Round nine: the first draft of this guard tested `str(newest) in text`
    #: over the whole entry — so limit 13 was satisfied by its own "13." LABEL
    #: before a word of content was read, and would have been satisfied by "k=3"
    #: after that. **A guard that cannot fail on the one limit whose subject is
    #: format 3**, written one round earlier to close a class of exactly that
    #: shape. Today all three limits pass for genuine reasons; the point is that
    #: two of them could stop doing so without this failing.
    VERSIONS_MENTIONED = re.compile(
        r"(?:formatVersion|format|version)[\s-]+((?:\d+(?:\s*(?:,|and|or)\s*)?)+)",
        re.I,
    )

    def _versions_in(self, text):
        found = set()
        for match in self.VERSIONS_MENTIONED.finditer(text):
            found.update(int(n) for n in re.findall(r"\d+", match.group(1)))
        return found

    def test_no_printed_limit_stops_short_of_the_newest_format(self):
        newest = max(ENTRY_FORMAT_VERSIONS)
        offenders = []
        for text in LIMITS:
            if "formatVersion" not in text:
                continue
            # Strip the numeric label so a limit cannot vouch for itself.
            body = text.split(".", 1)[1]
            if newest not in self._versions_in(body):
                offenders.append(text.split(".")[0] + ": " + " ".join(text.split())[:110])
        self.assertEqual(
            offenders,
            [],
            "these printed limits discuss formatVersion and never mention format %s, "
            "the only format Scorch will publish: %r" % (newest, offenders),
        )

    def test_the_rule_has_something_to_check(self):
        """Anti-vacuity. If no limit mentions formatVersion — because the word was
        reworded away — the loop above passes over an empty set and reports
        nothing, which is the same shape as the Markdown pin that matched zero
        sites and satisfied a universal claim."""
        discussing = [t for t in LIMITS if "formatVersion" in t]
        self.assertGreaterEqual(
            len(discussing),
            3,
            "expected at least three printed limits to discuss formatVersion; found "
            "%d, so this guard is checking almost nothing" % len(discussing),
        )


if __name__ == "__main__":
    unittest.main()
