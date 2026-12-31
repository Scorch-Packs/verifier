# -*- coding: utf-8 -*-
"""SPEC 1.10 §6.2a — the Genesis rarity ladder, and §13.15's vectors.

The first half points the verifier at every directory of ``fixtures/spec-1.10/``
and holds what it says to ``MANIFEST.json``'s ``expect`` blocks: the publisher's
daily root over all six tiers verifies end to end, through its leaf set and two
inclusion proofs (R01); the same statistics with two tiers exchanged are an
integrity failure naming the pair (R02); a name outside the ladder is a
capability limit on one check of one line, and the hash is still compared (R03).

The second half is the ladder itself, asked tier by tier and pair by pair rather
than through one fixture, because a fixture holding every tier proves nothing
about which one a regression dropped: each tier alone at formats 2 and 3, every
adjacent pair reversed, every retired name, and the agreement of three
independent statements of the order — this package's ``RARITY_ORDER``, SPEC
§6.2a's prose, and the publisher's enum as the manifest recorded it.

**Why there is no compatibility reading for ``ultra``, ``chase`` and
``one_of_one``**, which is the decision this module pins: they were the
publisher's names until it renamed them, and it measured, before
it ran, that no published entry committed a tier name at all. A name no honest
chain ever committed gets no special treatment; it is a name outside the ladder,
like any other (§6.2a, the manifest's ``ladder.retiredWhy``).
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

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier.__main__ import _INTEGRITY_CATEGORIES, main, verify_artifacts  # noqa: E402
from verifier.chain import (  # noqa: E402
    MALFORMED,
    RARITY_ORDER,
    SUPPORTED,
    Category,
    MalformedEntry,
    classify_entry,
    entry_hash,
    entry_preimage,
    member_readable,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.fetch import load_from_directory  # noqa: E402
from verifier.leafset import BOUND, parse_leaf_set, verify_leaf_set  # noqa: E402
from verifier import proof as proofs  # noqa: E402
from verifier.report import EXIT_CODES, Kind, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.10")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))

ENTRY_CLASSES = {"SUPPORTED": SUPPORTED, "MALFORMED": MALFORMED}
LADDER = tuple(MANIFEST["ladder"]["order"])
RETIRED = tuple(MANIFEST["ladder"]["retired"])
#: A manifest segment carrying a tier's name, not its length prefix.
TIER_NAME_SEGMENT = re.compile(r"^tierStats\[\d+\] utf8\(tier\) ")


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def _section_13_15() -> str:
    return _spec().split("### 13.15 The Genesis rarity ladder (1.10)", 1)[1]


# ---------------------------------------------------------------------------
# One run per vector directory
# ---------------------------------------------------------------------------

_RUNS = {}


def run(vector):
    cached = _RUNS.get(vector["id"])
    if cached is not None:
        return cached
    directory = os.path.join(VECTORS, vector["dir"])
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
    result = dict(vector=vector, report=report, entries=entries, chain=chain,
                  leaf_sets=leaf_sets, proofs=found)
    _RUNS[vector["id"]] = result
    return result


def runs():
    for vector in MANIFEST["vectors"]:
        yield run(vector)


class TestTheVectorsAreTheOnesTheSpecificationPrints(unittest.TestCase):
    """The positive control: the loops below cannot pass over a missing set."""

    def test_three_vectors_each_a_row_of_section_13_15_in_order(self):
        ids = [v["id"] for v in MANIFEST["vectors"]]
        self.assertEqual(ids, ["R01", "R02", "R03"])
        rows = re.findall(r"^\| \*\*(R\d\d)\*\* \|", _section_13_15(), re.M)
        self.assertEqual(rows, ids)

    def test_every_directory_holds_exactly_the_files_the_manifest_lists(self):
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            with self.subTest(vector=vector["id"]):
                self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]))
                for name, digest in vector["files"].items():
                    with open(os.path.join(directory, name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)

    def test_the_section_s_verdict_column_is_the_manifest_s(self):
        for vector in MANIFEST["vectors"]:
            (row,) = [
                line for line in _section_13_15().splitlines()
                if line.startswith("| **%s** |" % vector["id"])
            ]
            with self.subTest(vector=vector["id"]):
                self.assertEqual(row.rstrip(" |").rsplit("|", 1)[1].strip(),
                                 vector["expect"]["referenceVerdict"])


class TestEveryVectorReadsAsTheManifestSays(unittest.TestCase):
    def test_every_entry_is_classed_and_hashed_as_listed(self):
        for result in runs():
            expect = result["vector"]["expect"]
            with self.subTest(vector=result["vector"]["id"]):
                self.assertEqual(len(result["entries"]), len(expect["entries"]))
                for entry, kind, wanted in zip(result["entries"], result["chain"].classes,
                                               expect["entries"]):
                    self.assertEqual(entry.seq, wanted["seq"])
                    self.assertEqual(kind, ENTRY_CLASSES[wanted["cls"]])
                    self.assertEqual(entry.entry_hash, wanted["publishedEntryHash"])
                    self.assertEqual(entry.entry_hash, wanted["publisherHash"])
                    if wanted.get("hash") == "REPRODUCES":
                        self.assertEqual(entry_hash(entry), wanted["recomputedEntryHash"])

    def test_the_chain_s_integrity_problems_and_tier_limits(self):
        for result in runs():
            expect = result["vector"]["expect"]
            problems = result["chain"].problems
            with self.subTest(vector=result["vector"]["id"]):
                self.assertEqual(
                    sum(1 for p in problems if p.category in _INTEGRITY_CATEGORIES),
                    expect["chainIntegrityProblems"],
                    [p.render() for p in problems],
                )
                if "tierLimits" in expect:
                    limits = [p for p in problems if p.category is Category.LIMIT]
                    self.assertEqual(len(limits), len(expect["tierLimits"]))
                    for problem, tier in zip(limits, expect["tierLimits"]):
                        self.assertIn("names the rarity tier %r" % tier, problem.message)
                    self.assertNotIn(Category.CAPABILITY, [p.category for p in problems])

    def test_R02_names_the_first_out_of_order_pair(self):
        (vector,) = [v for v in MANIFEST["vectors"] if "outOfOrder" in v["expect"]]
        earlier, later = vector["expect"]["outOfOrder"]
        (problem,) = run(vector)["chain"].problems
        self.assertIs(problem.category, Category.MALFORMED)
        self.assertIn("%r follows %r" % (later, earlier), problem.message)
        self.assertIn("rarity enum's own order", problem.message)

    def test_the_leaf_set_binds(self):
        checked = 0
        for result in runs():
            for wanted in result["vector"]["expect"].get("leafSets", []):
                with self.subTest(vector=result["vector"]["id"], file=wanted["file"]):
                    parsed, verdict = result["leaf_sets"][wanted["file"]]
                    self.assertEqual(verdict.outcome, BOUND)
                    self.assertEqual(parsed.digest_hex, wanted["documentSha256"])
                    self.assertEqual(len(parsed.leaves), wanted["leafCount"])
                    checked += 1
        self.assertEqual(checked, 1)

    def test_both_proofs_verify_and_bind(self):
        """The half the chain alone does not show: a proof against an
        entry whose ladder this build cannot read is left UNBOUND (§8 step 6
        needs a verified chain), so the epic and the ignition card's holders
        could not prove their cards until the ladder was right."""
        checked = 0
        for result in runs():
            for wanted in result["vector"]["expect"].get("proofs", []):
                with self.subTest(vector=result["vector"]["id"], file=wanted["file"]):
                    document, verdict = result["proofs"][wanted["file"]]
                    self.assertEqual(verdict.proof_class, proofs.VERIFIED, verdict.findings)
                    self.assertTrue(verdict.bound)
                    self.assertTrue(all(verdict.steps.values()))
                    self.assertEqual(document["leafIndex"], wanted["leafIndex"])
                    self.assertEqual(document["treeSize"], wanted["treeSize"])
                    self.assertEqual(document["leafHash"], wanted["recomputedLeafHash"])
                    leaf = next(
                        item for item in MANIFEST["leaves"]
                        if item["leafHash"] == wanted["recomputedLeafHash"]
                    )
                    self.assertEqual(leaf["rarity"], wanted["rarity"])
                    checked += 1
        self.assertEqual(checked, 2)

    def test_the_report_and_the_command_line(self):
        for vector in MANIFEST["vectors"]:
            expect = vector["expect"]
            report = run(vector)["report"]
            with self.subTest(vector=vector["id"]):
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

    def test_the_current_platform_chain_is_verified_not_incomplete(self):
        """The observation this began with, as one assertion: the publisher's daily
        root over its own ladder, with its leaf set and proofs, is VERIFIED and
        carries no capability finding of any kind."""
        result = run(MANIFEST["vectors"][0])
        self.assertEqual(result["report"].verdict(), Verdict.VERIFIED)
        self.assertEqual(result["report"].of_kind(Kind.CAPABILITY), [])
        self.assertEqual([p.render() for p in result["chain"].problems], [])
        self.assertTrue(result["chain"].ok)


class TestTheHashVectorsAreTheBytesThisPackageBuilds(unittest.TestCase):
    def test_every_preimage_segment_for_segment(self):
        by_id = {v["id"]: v for v in MANIFEST["hashVectors"]}
        directories = {"H-ladder": "R01", "H-ladder-epic-legend-exchanged": "R02",
                       "H-ladder-unknown-tier": "R03"}
        self.assertEqual(sorted(by_id), sorted(directories))
        for hash_id, vector_id in directories.items():
            hashed = by_id[hash_id]
            joined = b"".join(bytes.fromhex(segment[1]) for segment in hashed["segments"])
            with self.subTest(vector=hash_id):
                self.assertEqual(len(joined), hashed["length"])
                self.assertEqual(hashlib.sha256(joined).hexdigest(), hashed["sha256"])
                (vector,) = [v for v in MANIFEST["vectors"] if v["id"] == vector_id]
                (entry,) = run(vector)["entries"]
                self.assertEqual(entry.entry_hash, hashed["sha256"])
                if vector_id != "R02":   # refused before any preimage is built
                    self.assertEqual(entry_preimage(entry), joined)
                names = [s[0].rsplit(" ", 1)[1] for s in hashed["segments"]
                         if TIER_NAME_SEGMENT.match(s[0])]
                self.assertEqual(names, [t["tier"] for t in hashed["tierStats"]])

    def test_the_tier_names_enter_the_preimage_in_the_ladder_s_order(self):
        (hashed,) = [v for v in MANIFEST["hashVectors"] if v["id"] == "H-ladder"]
        names = [bytes.fromhex(s[1]).decode("utf-8") for s in hashed["segments"]
                 if TIER_NAME_SEGMENT.match(s[0])]
        self.assertEqual(tuple(names), RARITY_ORDER)


# ---------------------------------------------------------------------------
# The ladder itself
# ---------------------------------------------------------------------------


def _document(stats, format_version=3):
    """A genesis daily root carrying ``stats``, with its hash computed by this
    package so that only §6.2a's rules can fail it."""
    lines = []
    for tier in stats:
        line = {"tier": tier, "cards": 1, "distinctHolders": 0, "topHolderCards": 0,
                "companyCards": 0}
        if format_version == 2:
            line = {"tier": tier, "cards": 1, "distinctHolders": 1, "topHolderCards": 1}
        lines.append(line)
    document = {
        "seq": 1, "prevEntryHash": None, "merkleRoot": "ab" * 32, "leafCount": len(lines),
        "salt": "05" * 32, "publishedAt": 1792382400321, "formatVersion": format_version,
        "entryType": "daily_root", "correctsSeq": 0, "correctionReason": "",
        "tierStats": lines, "entryHash": "00" * 32,
    }
    return document


def _verdict(stats, format_version=3):
    document = _document(stats, format_version)
    try:
        document["entryHash"] = entry_hash(parse_entry(document))
    except MalformedEntry:
        pass
    return verify_chain([parse_entry(document)])


class TestTheLadder(unittest.TestCase):
    def test_three_statements_of_the_order_agree(self):
        """This package, the specification's prose and the publisher's enum
        as the manifest recorded it — three sources, one order."""
        rule = re.search(
            r"^- tiers appear in the rarity enum's own order — (.+?)\n  — and \*\*never alphabetically\*\*",
            _spec(), re.M,
        )
        self.assertIsNotNone(rule, "SPEC §6.2a's ordering rule did not match")
        prose = tuple(re.findall(r"`([a-z_]+)`", rule.group(1)))
        self.assertEqual(prose, RARITY_ORDER)
        self.assertEqual(LADDER, RARITY_ORDER)
        self.assertEqual(tuple(MANIFEST["ladder"]["publisherEnum"]), RARITY_ORDER)

    def test_every_tier_alone_is_read_with_no_limit_at_formats_2_and_3(self):
        for format_version in (2, 3):
            for tier in RARITY_ORDER:
                with self.subTest(tier=tier, format=format_version):
                    verdict = _verdict([tier], format_version)
                    self.assertEqual([p.render() for p in verdict.problems], [])
                    self.assertTrue(verdict.ok)

    def test_the_whole_ladder_in_order_is_read_with_no_limit(self):
        verdict = _verdict(list(RARITY_ORDER))
        self.assertEqual([p.render() for p in verdict.problems], [])

    def test_every_adjacent_pair_reversed_is_refused_and_named(self):
        for lower, higher in zip(RARITY_ORDER, RARITY_ORDER[1:]):
            with self.subTest(pair=(lower, higher)):
                with self.assertRaises(MalformedEntry) as caught:
                    entry_preimage(parse_entry(_document([higher, lower])))
                self.assertIn("%r follows %r" % (lower, higher), str(caught.exception))

    def test_alphabetical_order_is_refused(self):
        with self.assertRaises(MalformedEntry):
            entry_preimage(parse_entry(_document(sorted(RARITY_ORDER))))

    def test_a_retired_name_is_a_limit_on_one_line_never_integrity(self):
        """The compatibility decision, pinned: no special reading, in either
        direction. A retired name neither verifies cleanly nor accuses."""
        for retired in RETIRED:
            with self.subTest(tier=retired):
                self.assertNotIn(retired, RARITY_ORDER)
                verdict = _verdict(["common", retired])
                categories = [p.category for p in verdict.problems]
                self.assertEqual(categories, [Category.LIMIT])
                self.assertIn("names the rarity tier %r" % retired, verdict.problems[0].message)
                self.assertEqual(verdict.hashes_reproduced, 1)
                self.assertEqual(classify_entry(parse_entry(_document(["common", retired]))).kind,
                                 SUPPORTED)

    def test_an_unknown_name_is_a_limit_and_the_rest_is_still_ordered(self):
        verdict = _verdict(["common", "mythic", "rare"])
        self.assertEqual([p.category for p in verdict.problems], [Category.LIMIT])
        self.assertEqual(verdict.hashes_reproduced, 1)
        with self.assertRaises(MalformedEntry):
            entry_preimage(parse_entry(_document(["rare", "mythic", "common"])))

    def test_a_name_differing_only_in_case_is_not_a_tier(self):
        verdict = _verdict(["common", "Epic"])
        self.assertEqual([p.category for p in verdict.problems], [Category.LIMIT])


class TestTheSpecificationSaysSo(unittest.TestCase):
    def test_the_change_is_announced_and_bounded(self):
        text = _spec()
        self.assertRegex(text, r"(?m)^\| 1\.10 \| ")
        section = text.split("### 6.2a Per-tier statistics", 1)[1].split("### 6.2b", 1)[0]
        for name in RARITY_ORDER + RETIRED:
            self.assertIn("`%s`" % name, section)

    def test_section_6_2a_states_what_a_name_outside_the_ladder_is(self):
        section = _spec().split("### 6.2a Per-tier statistics", 1)[1].split("### 6.2b", 1)[0]
        self.assertIn("A name outside the ladder", section)
        self.assertIn("capability", section)
        for name in RETIRED:
            self.assertIn("`%s`" % name, section)

    def test_the_section_s_examples_use_the_ladder(self):
        section = _spec().split("### 6.2a Per-tier statistics", 1)[1].split("### 6.2b", 1)[0]
        self.assertIn("`legend` is `00000006 6c6567656e64`", section)
        self.assertEqual(b"legend".hex(), "6c6567656e64")


if __name__ == "__main__":
    unittest.main()
