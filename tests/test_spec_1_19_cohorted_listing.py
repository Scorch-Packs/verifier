"""SPEC 1.19 — the privacy-cohorted listing, leaf format 5, sealed issuance
evidence, and §13.24's vectors.

Every card of one pack carries one ``issuedAt``, to
the millisecond, in every whole-ledger leaf set that holds it, so a stranger
can group a pack's cards — complete pack membership, which the publisher keeps private by default
while keeping card-level provenance public.

1.19 implements ``daily_root`` and ``correction`` at the open entry format 5,
committing a LISTING at leaf format 5 — five values, no ``issuedAt`` — that
gains and loses cards only in cohorts spanning at least three customer accounts
(§6.2n); a card awaiting its removal cohort carries a vacancy value no holder's
id reproduces (§4). A ``card_issuance``'s leaf set and proof are no longer owed
to the public (§9.2, §9.3): a pack's are sealed, and its holder's copy is
checked like a published one.

This module:

* points the verifier at every directory of ``fixtures/spec-1.19/`` and holds it
  to ``MANIFEST.json`` — verdicts, problem counts, classes, borrowed bytes;
* hashes B1's leaf and entry 9's preimage again from the manifest's labelled
  segments and asks this package's encoders for the same bytes;
* pins leaf format 5's encoding and refusals — ``issuedAt`` malformed on a
  listing leaf whatever its value — and entry format 5's whole-ledger rules;
* re-runs §6.2n's release rule on the manifest's holdings and holds every
  listing to it; shows no listing leaf carries an instant, pack A's instant is
  in no public file, and the vacant leaf is opened by nobody's id;
* walks the HTTPS route against an origin that seals every issuance document:
  VERIFIED, each ``404`` a sealed note, a listing's ``404`` still availability;
* checks a holder's sealed evidence offline with no request possible;
* checks the recorded SPEC 1.18 witness and what the report and the SPEC say.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import re
import struct
import sys
import unittest
import urllib.parse
from typing import Any, Dict, List

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import fetch  # noqa: E402
from verifier import proof as proofs  # noqa: E402
from verifier.__main__ import _INTEGRITY_CATEGORIES, main, verify_artifacts  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import (  # noqa: E402
    ENTRY_TYPES_BY_FORMAT,
    LISTING_ENTRY_TYPES,
    MALFORMED,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    EntryError,
    classify_entry,
    entry_hash,
    entry_preimage,
    leaf_format_for,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.commitment import holder_commitment  # noqa: E402
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.leaf import (  # noqa: E402
    LEAF_FORMAT_VERSIONS,
    LISTING_LEAF_FIELDS,
    LISTING_LEAF_FORMATS,
    NONCE_LEAF_FORMATS,
    Leaf,
    LeafError,
    encode_leaf,
    parse_leaf,
)
from verifier.leafset import (  # noqa: E402
    BOUND,
    FAILED as LEAF_SET_FAILED,
    LeafSetError,
    parse_leaf_set,
    verify_leaf_set,
)
from verifier.merkle import leaf_hash  # noqa: E402
from verifier.report import LIMITS, SPEC_VERSION, Kind, Report, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.19")
SPEC = os.path.join(ROOT, "SPEC.md")
ORIGIN = "https://scorch.test"

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))
BY_ID = {v["id"]: v for v in MANIFEST["vectors"]}
ACCOUNTS = MANIFEST["accounts"]
CARDS = MANIFEST["cards"]
CHAINS = MANIFEST["chains"]
TRACE = CHAINS["C"]["listingTrace"]
CHAIN = {c["seq"]: c for c in CHAINS["C"]["entries"]}
CHAIN_D = {c["seq"]: c for c in CHAINS["D"]["entries"]}
INSTANTS = CHAINS["C"]["issuanceInstants"]
ISSUANCE_SEQS = sorted(s for s, c in CHAIN.items() if c["entryType"] == "card_issuance")
LISTING_SEQS = sorted(s for s, c in CHAIN.items() if c["formatVersion"] == 5
                      and c["entryType"] in ("daily_root", "correction"))
#: Which vector directory carries each chain's public listings.
LISTING_DIR = {"C": "L01", "D": "L08", "P": "L10", "R": "L11"}
#: The release floor §6.2n fixes in the format. Written here, not imported: the
#: verifier has no such constant, because nothing published lets it check one.
FLOOR = 3


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def _section(start: str, end: str) -> str:
    text = _spec()
    at = text.index(start)
    return text[at:text.index(end, at + len(start))]


def _dir(vid: str) -> str:
    return os.path.join(VECTORS, BY_ID[vid]["dir"])


def _read(vid: str, name: str) -> bytes:
    with open(os.path.join(_dir(vid), name), "rb") as handle:
        return handle.read()


def _run(vid: str):
    return verify_artifacts(load_from_directory(_dir(vid)))


def _elements(vid: str = "L01") -> List[Dict[str, Any]]:
    directory = _dir(vid)
    names = sorted((n for n in os.listdir(directory) if re.fullmatch(r"entries-\d+\.json", n)),
                   key=lambda n: int(n.split("-")[1].split(".")[0]))
    out: List[Dict[str, Any]] = []
    for name in names:
        with open(os.path.join(directory, name), "rb") as handle:
            out.extend(json.load(handle)["entries"])
    return out


def _card_of(edition_id: str, serial_no: int) -> str:
    (name,) = [k for k, c in CARDS.items()
               if c["editionId"] == edition_id and c["serialNo"] == serial_no]
    return name


def _listing_leaf(**overrides) -> Dict[str, Any]:
    leaf = json.loads(_read("L01", "leaf-set-9.json"))["leaves"][0]
    leaf.update(overrides)
    return leaf


# ---------------------------------------------------------------------------
# §13.24's vectors, against the manifest
# ---------------------------------------------------------------------------


class TestTheVectors(unittest.TestCase):
    def test_every_file_is_the_manifest_s_bytes(self):
        for vector in MANIFEST["vectors"]:
            for name, digest in vector["files"].items():
                with self.subTest(vector=vector["id"], file=name):
                    self.assertEqual(hashlib.sha256(_read(vector["id"], name)).hexdigest(), digest)
            self.assertEqual(set(os.listdir(_dir(vector["id"]))), set(vector["files"]),
                             vector["id"])

    def test_every_verdict_and_every_count(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                report = _run(vector["id"])
                expect = vector["expect"]
                self.assertIs(report.verdict(), Verdict(expect["verdict"]),
                              [f.render() for f in report.findings if f.kind is not Kind.NOTE])
                artifacts = load_from_directory(_dir(vector["id"]))
                entries, _r, _n = parse_entries(artifacts.entries.parsed)
                verdict = verify_chain(entries)
                integrity = [p for p in verdict.problems if p.category in _INTEGRITY_CATEGORIES]
                self.assertEqual(len(integrity), expect["chainIntegrityProblems"],
                                 [p.render() for p in integrity])
                for phrase in expect.get("chainProblems", []):
                    self.assertTrue(any(phrase in p.render() for p in integrity),
                                    "%r not among %r" % (phrase, [p.render() for p in integrity]))
                for want in expect.get("entries", []):
                    (entry,) = [e for e in entries if e.seq == want["seq"]]
                    self.assertEqual(classify_entry(entry).kind,
                                     {"SUPPORTED": SUPPORTED, "MALFORMED": MALFORMED}[want["cls"]])
                    if want.get("hash") == "REPRODUCES":
                        self.assertEqual(entry_hash(entry), entry.entry_hash)
                    if "leafFormat" in want:
                        self.assertEqual(leaf_format_for(entry.format_version, entry.entry_type),
                                         want["leafFormat"])
                # No vector here has a capability or availability finding: a
                # sealed issuance document is not a gap.
                self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
                self.assertEqual(report.of_kind(Kind.AVAILABILITY), [])

    def test_every_leaf_set_and_proof_outcome(self):
        checked = 0
        for vector in MANIFEST["vectors"]:
            expect = vector["expect"]
            artifacts = load_from_directory(_dir(vector["id"]))
            entries, _r, _n = parse_entries(artifacts.entries.parsed)
            by_seq = {e.seq: e for e in entries}
            for want in expect.get("leafSets", []):
                with self.subTest(vector=vector["id"], file=want["file"]):
                    raw = _read(vector["id"], want["file"])
                    if want["outcome"] == "MALFORMED":
                        with self.assertRaises(LeafSetError):
                            parse_leaf_set(raw, want["file"])
                        checked += 1
                        continue
                    document = parse_leaf_set(raw, want["file"])
                    result = verify_leaf_set(document, by_seq.get(document.seq))
                    self.assertEqual(result.outcome,
                                     {"BOUND": BOUND, "FAILED": LEAF_SET_FAILED}[want["outcome"]],
                                     [f.render() for f in result.findings])
                    if "leafFormat" in want:
                        self.assertEqual(document.leaf_format_version, want["leafFormat"])
                    if "recomputedRoot" in want:
                        self.assertEqual(result.recomputed_root, want["recomputedRoot"])
                    checked += 1
            for want in expect.get("proofs", []):
                with self.subTest(vector=vector["id"], file=want["file"]):
                    payload = json.loads(_read(vector["id"], want["file"]))
                    result = proofs.classify_proof(payload, by_seq, True, {}, want["file"])
                    self.assertEqual(result.proof_class, want["cls"].lower(),
                                     [f.render() for f in result.findings])
                    checked += 1
        self.assertGreaterEqual(checked, 15)

    def test_the_holder_s_walk_is_the_public_walk_byte_for_byte(self):
        checked = 0
        for vector in MANIFEST["vectors"]:
            for name, source in vector["expect"].get("sameBytesAs", {}).items():
                with open(os.path.join(ROOT, source), "rb") as theirs:
                    self.assertEqual(_read(vector["id"], name), theirs.read(), name)
                checked += 1
        # L02's three pages are L01's; L08 reuses L01's genesis and listings 4, 7
        # and 9 (chain D is chain C to seq 9); L09's three pages are L08's.
        self.assertEqual(checked, 11)

    def test_l01_publishes_no_card_issuance_document_and_says_no_card_was_checked(self):
        report = _run("L01")
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        names = os.listdir(_dir("L01"))
        for seq in ISSUANCE_SEQS:
            self.assertNotIn("leaf-set-%d.json" % seq, names)
        self.assertEqual(BY_ID["L01"]["expect"]["sealedIssuances"], ISSUANCE_SEQS)
        lines = " ".join(report.lines)
        for seq in ISSUANCE_SEQS:
            self.assertIn("entry %d's root is the hash of a leaf-format-4 leaf" % seq, lines)
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        self.assertIs(report.conformance["C4"].status, Status.CHECKED)

    def test_l02_is_checked_offline_no_request_can_be_made(self):
        """§9.2, §12: a holder's sealed evidence is checked against the public
        walk with nothing asked of any endpoint. ``http_get`` is made to fail the
        test if anything calls it."""
        original = fetch.http_get

        def refuse(*_a, **_k):
            raise AssertionError("a holder's evidence must not need a request")

        fetch.http_get = refuse
        self.addCleanup(setattr, fetch, "http_get", original)
        report = _run("L02")
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        self.assertIs(report.conformance["C4"].status, Status.CHECKED)
        self.assertEqual(report.counters["entry hashes reproduced"], 13)


# ---------------------------------------------------------------------------
# The values the prose prints
# ---------------------------------------------------------------------------


def _vector(name: str) -> Dict[str, Any]:
    (found,) = [h for h in MANIFEST["hashVectors"] if h["name"] == name]
    return found


class TestTheValuesFromTheProse(unittest.TestCase):
    def test_b1_s_leaf_is_160_bytes_and_the_package_encodes_it_byte_for_byte(self):
        vector = _vector("leaf-B1-at-9")
        segments = b"".join(bytes.fromhex(h) for _n, h in vector["segments"])
        self.assertEqual(len(segments), 160)
        self.assertEqual(vector["bytes"], 160)
        self.assertEqual([n for n, _h in vector["segments"]],
                         ["u32(leafFormat)", "lp(editionId)", "u64(serialNo)",
                          "lp(artworkContentHash)", "lp(metadataContentHash)",
                          "lp(holderCommitment)"])
        self.assertEqual(hashlib.sha256(b"\x00" + segments).hexdigest(), vector["leafHash"])
        document = parse_leaf_set(_read("L01", "leaf-set-9.json"))
        b1 = [l for l in document.leaves if _card_of(l.edition_id, l.serial_no) == "B1"][0]
        self.assertEqual(encode_leaf(b1, 5), segments)
        self.assertEqual(leaf_hash(encode_leaf(b1, 5)).hex(), vector["leafHash"])
        self.assertIn(vector["leafHash"], _spec())
        # B's commitment, recomputed by this package from B's id and entry 9's salt.
        self.assertEqual(
            b1.holder_commitment,
            holder_commitment(5, ACCOUNTS["B"]["verificationId"], bytes.fromhex(CHAIN[9]["salt"]),
                              b1.edition_id, b1.serial_no, "daily_root"),
        )

    def test_entry_9_s_preimage(self):
        vector = _vector("entry-9")
        segments = b"".join(bytes.fromhex(h) for _n, h in vector["segments"])
        (element,) = [e for e in _elements() if e["seq"] == 9]
        entry = parse_entry(element)
        self.assertEqual(entry_preimage(entry), segments)
        self.assertEqual(hashlib.sha256(segments).hexdigest(), vector["entryHash"])
        self.assertEqual(entry.entry_hash, vector["entryHash"])
        self.assertIn(vector["entryHash"], _spec())

    def test_the_mistakes_table(self):
        wrong_leaf = _vector("leaf-B1-at-9-mistaken-with-issuedAt-at-leaf-format-5")["leafHash"]
        wrong_entry = _vector("entry-9-as-format-3")["entryHash"]
        spec = _section("### 13.24", "**What these catch.**")
        self.assertIn(wrong_leaf, spec)
        self.assertIn(wrong_entry, spec)
        listing = parse_leaf_set(_read("L01", "leaf-set-9.json"))
        self.assertNotIn(wrong_leaf, [leaf_hash(encode_leaf(l, 5)).hex() for l in listing.leaves])
        self.assertNotEqual(wrong_entry, CHAIN[9]["entryHash"])


# ---------------------------------------------------------------------------
# Leaf format 5
# ---------------------------------------------------------------------------


class TestLeafFormatFive(unittest.TestCase):
    def test_the_tables(self):
        self.assertEqual(LEAF_FORMAT_VERSIONS, (1, 2, 3, 4, 5))
        self.assertEqual(LISTING_LEAF_FORMATS, (5,))
        self.assertEqual(NONCE_LEAF_FORMATS, (4,))
        self.assertEqual(LISTING_LEAF_FIELDS, ("artworkContentHash", "editionId",
                                               "holderCommitment", "metadataContentHash",
                                               "serialNo"))

    def test_issued_at_on_a_listing_leaf_is_malformed_whatever_its_value(self):
        """§3.1, §7.2: the member is the defect. Not a note: it cannot change the
        root, which is exactly why reading past it would verify a document that
        publishes the instant the format withholds."""
        for value in (INSTANTS["B1"], 0, -1, "2026-11-15", None, 1.5):
            with self.subTest(value=value):
                with self.assertRaises(LeafError) as caught:
                    parse_leaf(_listing_leaf(issuedAt=value), leaf_format=5)
                self.assertIn("MUST NOT", str(caught.exception))

    def test_the_same_leaf_is_read_at_leaf_format_5_without_it(self):
        leaf, notes = parse_leaf(_listing_leaf(), leaf_format=5)
        self.assertIsNone(leaf.issued_at)
        self.assertEqual(notes, [])

    def test_a_leaf_nonce_on_a_listing_leaf_is_only_unread(self):
        """Every other member a leaf format does not define stays a note (§7.2)."""
        leaf, notes = parse_leaf(_listing_leaf(leafNonce="11" * 32), leaf_format=5)
        self.assertIsNone(leaf.leaf_nonce)
        self.assertTrue(any("leafNonce" in n for n in notes), notes)

    def test_the_encoding_has_no_instant_in_it(self):
        leaf, _ = parse_leaf(_listing_leaf(), leaf_format=5)
        five = encode_leaf(leaf, 5)
        three = encode_leaf(Leaf(leaf.edition_id, leaf.serial_no, 1234,
                                 leaf.artwork_content_hash, leaf.metadata_content_hash,
                                 leaf.holder_commitment), 3)
        self.assertEqual(len(five), 160)
        self.assertEqual(len(three), 168)
        self.assertEqual(five[:4], struct.pack(">I", 5))
        # Format 3's bytes with its first word and its u64(issuedAt) removed.
        self.assertEqual(five[4:], three[4:4 + 40 + 8] + three[4 + 40 + 8 + 8:])

    def test_the_encoder_refuses_in_both_directions(self):
        leaf, _ = parse_leaf(_listing_leaf(), leaf_format=5)
        with self.assertRaises(LeafError):
            encode_leaf(leaf, 3)
        timed = Leaf(leaf.edition_id, leaf.serial_no, 1234, leaf.artwork_content_hash,
                     leaf.metadata_content_hash, leaf.holder_commitment)
        with self.assertRaises(LeafError):
            encode_leaf(timed, 5)

    def test_a_proof_whose_listing_leaf_carries_issued_at_is_malformed(self):
        payload = json.loads(_read("L01", "proof-b1-at-9.json"))
        artifacts = load_from_directory(_dir("L01"))
        entries, _r, _n = parse_entries(artifacts.entries.parsed)
        by_seq = {e.seq: e for e in entries}
        self.assertEqual(proofs.classify_proof(payload, by_seq, True, {}, "p").proof_class,
                         "verified")
        payload["leaf"]["issuedAt"] = INSTANTS["B1"]
        self.assertEqual(proofs.classify_proof(payload, by_seq, True, {}, "p").proof_class,
                         "malformed")

    def test_a_listing_leaf_set_bound_to_a_format_3_root_fails(self):
        """§7.3: the leaf format is the table's for the ENTRY it binds to."""
        elements = copy.deepcopy(_elements())
        artifacts = load_from_directory(_dir("L01"))
        entries, _r, _n = parse_entries(artifacts.entries.parsed)
        document = parse_leaf_set(_read("L01", "leaf-set-1.json"))
        self.assertEqual(verify_leaf_set(document, entries[0]).outcome, BOUND)
        declared_5 = json.loads(_read("L01", "leaf-set-1.json"))
        declared_5["leafFormatVersion"] = 5
        result = verify_leaf_set(parse_leaf_set(scj_bytes(declared_5)), entries[0])
        self.assertEqual(result.outcome, LEAF_SET_FAILED)
        self.assertTrue(elements)


# ---------------------------------------------------------------------------
# Entry format 5's whole-ledger types
# ---------------------------------------------------------------------------


def _element(seq: int, **overrides) -> Dict[str, Any]:
    (element,) = [e for e in _elements() if e["seq"] == seq]
    element = copy.deepcopy(element)
    element.update(overrides)
    return element


class TestEntryFormatFiveWholeLedger(unittest.TestCase):
    def test_the_tables(self):
        self.assertEqual(ENTRY_TYPES_BY_FORMAT[5], ("card_issuance", "daily_root", "correction"))
        self.assertEqual(LISTING_ENTRY_TYPES, {(5, "daily_root"), (5, "correction")})
        self.assertEqual(leaf_format_for(5, "daily_root"), 5)
        self.assertEqual(leaf_format_for(5, "correction"), 5)
        self.assertEqual(leaf_format_for(5, "card_issuance"), 4)
        for version in (1, 2, 3):
            self.assertEqual(leaf_format_for(version, "daily_root"), version)

    def test_draw_open_seq_is_required_and_zero(self):
        self.assertIs(classify_entry(parse_entry(_element(9))).kind, SUPPORTED)
        absent = {k: v for k, v in _element(9).items() if k != "drawOpenSeq"}
        self.assertIs(classify_entry(parse_entry(absent)).kind, MALFORMED)
        self.assertIs(classify_entry(parse_entry(_element(9, drawOpenSeq=4))).kind, MALFORMED)
        with self.assertRaises(EntryError):
            parse_entry(_element(9, drawOpenSeq=None))

    def test_format_3_s_coarse_rules_hold_at_format_5(self):
        stats = _element(9)["tierStats"]
        cases = {
            "an exact count below k": [dict(stats[0], distinctHolders=2), stats[1]],
            "a half-bucketed pair": [stats[0], dict(stats[1], topHolderCards=1)],
            "companyCards missing": [{k: v for k, v in stats[0].items() if k != "companyCards"},
                                     stats[1]],
            "the tiers out of order": [stats[1], stats[0]],
            "a count that is not leafCount": [dict(stats[0], cards=4), stats[1]],
        }
        for name, bad in cases.items():
            with self.subTest(case=name):
                try:
                    entry = parse_entry(_element(9, tierStats=bad))
                except EntryError:
                    continue
                self.assertIs(classify_entry(entry).kind, MALFORMED)

    def test_the_sentinel_reads_as_the_sentinel_at_format_5(self):
        entry = parse_entry(_element(9))
        rare = entry.tier_stats[1]
        self.assertEqual((rare.distinct_holders, rare.top_holder_cards), (0, 0))
        self.assertIn("fewer than 3 customer holder(s)", rare.describe(5))

    def test_a_correction_at_format_5(self):
        entry = parse_entry(_element(12))
        self.assertIs(classify_entry(entry).kind, SUPPORTED)
        self.assertEqual(entry.corrects_seq, 11)
        self.assertIs(classify_entry(parse_entry(_element(12, correctsSeq=0))).kind, MALFORMED)
        self.assertIs(classify_entry(parse_entry(_element(12, correctionReason=""))).kind,
                      MALFORMED)

    def test_the_draw_types_are_still_unsupported_at_format_5(self):
        """§0.5 step 3, §6.2c: registered at format 5 and not implemented there —
        capability, never integrity. 1.19 implements the two whole-ledger types,
        and nothing else."""
        for entry_type in ("draw_open", "draw_digital_close", "draw_snapshot", "draw_void",
                           "example_future_type"):
            with self.subTest(entry_type=entry_type):
                entry = parse_entry(_element(9, entryType=entry_type))
                self.assertIs(classify_entry(entry).kind, UNSUPPORTED_TYPE)

    def test_an_earlier_whole_ledger_format_after_a_listing_is_flagged(self):
        """§6.2n (review non-blocking 5): a format-3 daily_root after a format-5
        listing is a PUBLISHER OBLIGATION note — the arithmetic holds, so not
        integrity — and never silent."""
        from verifier.chain import entry_hash as eh
        elements = _elements()
        last = elements[-1]
        regression = {k: v for k, v in last.items() if k != "drawOpenSeq"}
        regression.update(seq=last["seq"] + 1, prevEntryHash=last["entryHash"], formatVersion=3,
                          publishedAt=last["publishedAt"] + 1, salt="77" * 32)
        regression["entryHash"] = eh(parse_entry(dict(regression, entryHash="00" * 32)))
        from verifier.fetch import ArtifactSet, LoadedDocument
        artifacts = ArtifactSet(description="x")
        # 1.0's bare array: the run, read whole (§9.1).
        artifacts.entries = LoadedDocument(origin="x", raw=b"", parsed=elements + [regression])
        report = verify_artifacts(artifacts)
        notes = [f.message for f in report.of_kind(Kind.NOTE) if "PUBLISHER OBLIGATION" in f.message
                 and "format-3 daily_root written after entry 4" in f.message]
        self.assertEqual(len(notes), 1, [f.message for f in report.of_kind(Kind.NOTE)])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        clean = verify_artifacts(load_from_directory(_dir("L01")))
        self.assertFalse(any("written after entry" in f.message for f in clean.of_kind(Kind.NOTE)))

    def test_a_format_4_daily_root_and_a_format_6_one_are_capability(self):
        four = parse_entry(_element(9, formatVersion=4))
        self.assertIs(classify_entry(four).kind, UNSUPPORTED_TYPE)
        # An unsupported FORMAT until SPEC 1.23 defined format 6, which registers
        # daily_root and implements it not at all (§6.2c, §13.28's X29h): an
        # unsupported TYPE now. Capability either way; format 7 is the format.
        six = parse_entry(_element(9, formatVersion=6))
        self.assertIs(classify_entry(six).kind, UNSUPPORTED_TYPE)
        seven = parse_entry(_element(9, formatVersion=7))
        self.assertIs(classify_entry(seven).kind, UNSUPPORTED_FORMAT)


# ---------------------------------------------------------------------------
# §6.2n's rule, re-run on the manifest's holdings
# ---------------------------------------------------------------------------


def _published_listing(chain: str, seq: int) -> List[str]:
    document = parse_leaf_set(_read(LISTING_DIR[chain], "leaf-set-%d.json" % seq))
    return [_card_of(l.edition_id, l.serial_no) for l in document.leaves]


def _published_listing_any(chain: str, seq: int) -> List[str]:
    """The identities a published whole-ledger leaf set of any format names."""
    document = parse_leaf_set(_read(LISTING_DIR[chain], "leaf-set-%d.json" % seq))
    return [_card_of(l.edition_id, l.serial_no) for l in document.leaves]


def _published_stats(chain: str, seq: int) -> List[Dict[str, Any]]:
    (element,) = [e for e in _elements(LISTING_DIR[chain]) if e["seq"] == seq]
    return element["tierStats"]


def _reference_stats(attribution: Dict[str, Any]) -> List[Dict[str, Any]]:
    """§6.2b's coarse lines (k = 3), computed as §6.2n says: over the PUBLIC
    ATTRIBUTION of every listed card — never over today's live holders."""
    out = []
    for tier in ("common", "uncommon", "rare", "epic", "legend", "ignition"):
        cards = [c for c in sorted(attribution) if CARDS[c]["tier"] == tier]
        if not cards:
            continue
        holders: Dict[str, int] = {}
        for c in cards:
            holders[attribution[c]] = holders.get(attribution[c], 0) + 1
        customers = [a for a in holders if ACCOUNTS[a]["kind"] == "customer"]
        exact = len(customers) >= FLOOR
        out.append({"tier": tier, "cards": len(cards),
                    "distinctHolders": len(holders) if exact else 0,
                    "topHolderCards": max(holders.values()) if exact else 0,
                    "companyCards": sum(n for a, n in holders.items()
                                        if ACCOUNTS[a]["kind"] != "customer")})
    return out


def _rule(previous: Dict[str, str], previous_path: Dict[str, str], held: Dict[str, str],
          held_path: Dict[str, str], ever_public=frozenset()) -> Dict[str, Any]:
    """§6.2n's rule, from the SPEC's steps (R2): the cohorts govern LISTING
    MEMBERSHIP. Removals are the listed identities no longer eligible, additions
    the eligible identities not listed; only those vote, each through a pack
    card that visibly moves. A card listed before and eligible now rides along
    under its current holder and votes for nothing. And (R3) only a FRESH
    addition votes: one in no earlier whole-ledger listing, ``ever_public`` —
    which the caller reads from the published leaf sets, never from a label."""
    def customer(account: str) -> bool:
        return ACCOUNTS[account]["kind"] == "customer"

    removals = sorted(c for c in previous if c not in held)
    additions = sorted(c for c in held if c not in previous)
    riding = sorted(c for c in held if c in previous)
    q_rem = sorted({previous[c] for c in removals
                    if customer(previous[c]) and previous_path[c] == "pack"})
    fresh = sorted(c for c in additions if c not in ever_public)
    q_add = sorted({held[c] for c in fresh if customer(held[c]) and held_path[c] == "pack"})
    rel_rem = removals if len(q_rem) >= FLOOR else []
    rel_add = additions if len(q_add) >= FLOOR else []
    attribution = {c: a for c, a in previous.items() if c not in rel_rem}
    for c in riding + rel_add:
        attribution[c] = held[c]
    return {"pendingRemovals": removals, "qualifyingRemovalAccounts": q_rem,
            "removalsReleased": rel_rem, "pendingAdditions": additions,
            "qualifyingAdditionAccounts": q_add, "additionsReleased": rel_add,
            "ridingAlong": riding, "attribution": attribution, "freshAdditions": fresh,
            "reenteringAdditions": sorted(c for c in additions if c in ever_public)}


def _r1_counting(previous: Dict[str, str], previous_path: Dict[str, str], held: Dict[str, str],
                 held_path: Dict[str, str]) -> Dict[str, List[str]]:
    """The first correction's counting, one step: over ATTRIBUTIONS, so a holder
    change votes in both directions. Kept here only to show what L10 refutes."""
    def votes(cards, account_of, path_of):
        return {account_of[c] for c in cards
                if ACCOUNTS[account_of[c]]["kind"] == "customer" and path_of[c] == "pack"}

    rem = sorted(c for c in previous if held.get(c) != previous[c])
    rel_rem = rem if len(votes(rem, previous, previous_path)) >= FLOOR else []
    after = {c: a for c, a in previous.items() if c not in rel_rem}
    add = sorted(c for c in held if c not in after)
    rel_add = add if len(votes(add, held, held_path)) >= FLOOR else []
    return {"leave": sorted(c for c in rel_rem if c not in held),
            "enter": sorted(c for c in rel_add if c not in previous)}


def _walk_rule(chain: str):
    """Yield (row, the rule's answer) for every listing of a chain, carrying the
    previous attribution and paths forward from the RULE, never from the trace."""
    previous: Dict[str, str] = {}
    previous_path: Dict[str, str] = {}
    # PUBLIC HISTORY: every identity in the published leaf set of any earlier
    # whole-ledger entry of the chain — the genesis's included — read from the
    # vector's own files.
    ever_public = set(_published_listing_any(chain, 1))
    for row in CHAINS[chain]["listingTrace"]:
        got = _rule(previous, previous_path, row["held"], row["heldPath"], frozenset(ever_public))
        yield row, got, previous, previous_path
        ever_public |= set(_published_listing(chain, row["seq"]))
        for c in got["ridingAlong"] + got["additionsReleased"]:
            previous_path[c] = row["heldPath"][c]
        previous = got["attribution"]


class TestTheReleaseRule(unittest.TestCase):
    def test_the_rule_reproduces_every_listing_and_every_statistic(self):
        """Re-run §6.2n on each chain's live holdings, from nothing but the
        previous listing: membership, attribution and tierStats must all be the
        published ones."""
        released = 0
        for chain in ("C", "D", "P", "R"):
            for row, got, previous, _pp in _walk_rule(chain):
                with self.subTest(chain=chain, seq=row["seq"]):
                    self.assertEqual(row["attributionBefore"], previous)
                    for key in ("pendingRemovals", "qualifyingRemovalAccounts", "removalsReleased",
                                "pendingAdditions", "qualifyingAdditionAccounts",
                                "additionsReleased", "ridingAlong", "attribution",
                                "freshAdditions", "reenteringAdditions"):
                        self.assertEqual(row[key], got[key], key)
                    self.assertEqual(set(_published_listing(chain, row["seq"])),
                                     set(got["attribution"]))
                    self.assertEqual(_published_stats(chain, row["seq"]),
                                     _reference_stats(got["attribution"]))
                    released += len(got["removalsReleased"]) + len(got["additionsReleased"])
        # C: 5 in, 3 out. D: 5 in, 3 in, 3 out. P: 5 in. R: 3 in, 3 out, 8 in.
        self.assertEqual(released, 8 + 11 + 5 + 14)

    def test_every_released_cohort_is_three_accounts_of_visible_cards(self):
        """THE INVARIANT: in every entry, the cards a
        reader sees enter belong to at least three qualifying accounts, and the
        cards a reader sees leave were attributed to at least three — so no
        released cohort is one account's pack on its own."""
        for chain in ("C", "D", "P", "R"):
            rows = CHAINS[chain]["listingTrace"]
            before: List[str] = []
            seen: set = set()
            for row in rows:
                after = _published_listing(chain, row["seq"])
                entered, left = set(after) - set(before), set(before) - set(after)
                with self.subTest(chain=chain, seq=row["seq"]):
                    if entered:
                        # R3: only cards no earlier listing named are cover.
                        voters = {row["held"][c] for c in entered - seen
                                  if ACCOUNTS[row["held"][c]]["kind"] == "customer"
                                  and row["heldPath"][c] == "pack"}
                        self.assertGreaterEqual(len(voters), FLOOR)
                    if left:
                        voters = {row["attributionBefore"][c] for c in left}
                        self.assertGreaterEqual(len(voters), FLOOR)
                    self.assertEqual(sorted(entered), row["additionsReleased"])
                    self.assertEqual(sorted(left), row["removalsReleased"])
                before = after
                seen |= set(after)

    def test_l11_re_entries_are_no_cover(self):
        """Chain R, entry 13 — the residual found at 9c32f16. A's S1 and B's T1
        were listed at 5 and removed at 6, and are issued again; C's two-card
        pack W is fresh; D's welcome card and M's Recipe output are not pack
        cards. Counting every true addition (9c32f16) A, B and C vote and all
        enter; subtracting the identities a reader saw at 5 leaves C's pack and
        two non-pack cards. Counting only fresh additions, C alone votes:
        withheld. Read from the published leaf sets, not from a label."""
        rows = {r["seq"]: r for r in CHAINS["R"]["listingTrace"]}
        row = rows[13]
        history = set(_published_listing("R", 5)) | set(_published_listing("R", 6))
        additions = set(row["pendingAdditions"])
        self.assertEqual(additions & history, {"S1", "T1"})
        self.assertEqual({row["held"][c] for c in additions & history}, {"A", "B"})
        self.assertEqual(row["qualifyingAdditionAccounts"], ["C"])
        self.assertEqual(row["additionsReleased"], [])
        self.assertEqual(_published_listing("R", 13), [])
        # What every-true-addition counting would have released, and what a
        # reader recovers from it by subtracting public history.
        would = set(row["r2Counting"]["additionsReleased"])
        self.assertEqual(row["r2Counting"]["qualifyingAdditionAccounts"], ["A", "B", "C"])
        remainder = {c for c in would - history if row["heldPath"][c] == "pack"}
        self.assertEqual({row["held"][c] for c in remainder}, {"C"})
        self.assertEqual(sorted(remainder), ["W1", "W2"])

    def test_three_fresh_accounts_release_and_re_entries_ride_along(self):
        rows = {r["seq"]: r for r in CHAINS["R"]["listingTrace"]}
        row = rows[16]
        self.assertEqual(row["qualifyingAdditionAccounts"], ["C", "E", "G"])
        self.assertEqual(row["reenteringAdditions"], ["S1", "T1"])
        self.assertIn("S1", row["additionsReleased"])
        self.assertIn("T1", row["additionsReleased"])
        self.assertEqual(set(_published_listing("R", 16)),
                         {"S1", "T1", "W1", "W2", "V1", "O1", "X1", "Y1"})
        # The re-entries are true additions all along, and their accounts never vote.
        for seq in (13, 16):
            self.assertIn("S1", rows[seq]["pendingAdditions"])
            self.assertNotIn("A", rows[seq]["qualifyingAdditionAccounts"])
            self.assertNotIn("B", rows[seq]["qualifyingAdditionAccounts"])
            # Non-pack paths never vote either.
            self.assertNotIn("D", rows[seq]["qualifyingAdditionAccounts"])
            self.assertNotIn("M", rows[seq]["qualifyingAdditionAccounts"])

    def test_freshness_is_all_public_history_not_the_previous_listing(self):
        """At chain R's 13 the previous listing (6) is empty: judged against it
        alone, S1 and T1 look fresh and A and B would vote. Judged against
        every earlier listing they are re-entries."""
        rows = {r["seq"]: r for r in CHAINS["R"]["listingTrace"]}
        self.assertEqual(_published_listing("R", 6), [])
        self.assertEqual(rows[13]["attributionBefore"], {})
        self.assertEqual(rows[13]["reenteringAdditions"], ["S1", "T1"])

    def test_chain_d_c1_re_enters_as_a_non_voting_true_addition(self):
        rows = {r["seq"]: r for r in CHAINS["D"]["listingTrace"]}
        self.assertEqual(rows[20]["pendingAdditions"], ["C1"])
        self.assertEqual(rows[20]["reenteringAdditions"], ["C1"])
        self.assertEqual(rows[20]["qualifyingAdditionAccounts"], [])

    def test_l10_the_padding_attack_is_refused(self):
        """Chain P, entry 13 — a review's reproduction. X (B's) and Y (D's)
        were issued again to A and G while listed; C's two-card pack Q left; E
        bought a two-card pack R. Counted over attributions (8ebacdc) B, D, C vote
        to remove and A, G, E to add, and the listing would change by exactly
        -{Q1, Q2} +{R1, R2}: C's pack out alone and E's pack in alone. Counted
        over identities only C and only E vote, and neither pack moves."""
        rows = {r["seq"]: r for r in CHAINS["P"]["listingTrace"]}
        row = rows[13]
        self.assertEqual(row["ridingAlong"], ["X", "Y", "Z"])
        self.assertEqual(row["held"]["X"], "A")
        self.assertEqual(row["held"]["Y"], "G")
        self.assertEqual(row["qualifyingRemovalAccounts"], ["C"])
        self.assertEqual(row["qualifyingAdditionAccounts"], ["E"])
        self.assertEqual(row["removalsReleased"], [])
        self.assertEqual(row["additionsReleased"], [])
        self.assertEqual(_published_listing("P", 13), _published_listing("P", 8))
        self.assertEqual(sorted(row["vacant"]), ["Q1", "Q2"])
        # What the R1 counting would have released, from the same state.
        previous = dict(row["attributionBefore"])
        previous_path = {c: "pack" for c in previous}
        r1 = _r1_counting(previous, previous_path, row["held"], row["heldPath"])
        self.assertEqual(r1, {"leave": ["Q1", "Q2"], "enter": ["R1", "R2"]})
        self.assertEqual(r1, row["r1Counting"]["visibleChange"])
        self.assertEqual({row["attributionBefore"][c] for c in r1["leave"]}, {"C"})
        self.assertEqual({row["held"][c] for c in r1["enter"]}, {"E"})

    def test_a_three_account_count_needs_three_accounts_of_moving_cards(self):
        """A release with three accounts is insufficient unless those accounts
        are represented by cards that visibly move in that direction: chain D's
        entry 14 has A's and C's removals and three ACCOUNTS with listed cards
        changing nothing (A1, B1, D1 ride along) — withheld."""
        rows = {r["seq"]: r for r in CHAINS["D"]["listingTrace"]}
        self.assertEqual(rows[14]["pendingRemovals"], ["A2", "C1"])
        self.assertEqual(rows[14]["qualifyingRemovalAccounts"], ["A", "C"])
        self.assertEqual(rows[14]["removalsReleased"], [])
        self.assertEqual(rows[17]["removalsReleased"], [])
        self.assertEqual(rows[18]["qualifyingRemovalAccounts"], ["A", "C", "E"])
        self.assertEqual(rows[18]["removalsReleased"], ["A2", "C1", "E1"])

    def test_no_statistic_moves_on_a_withheld_membership_change(self):
        """THE R1 INVARIANT, kept: a listing whose only changes are withheld
        removals and additions publishes the same tier lines as the one before.
        (A rider's holder change may move them — it is no membership change —
        and is excluded here by requiring every rider's holder unchanged.)"""
        checked = 0
        for chain in ("C", "D", "P", "R"):
            rows = CHAINS[chain]["listingTrace"]
            for before, after in zip(rows, rows[1:]):
                if after["removalsReleased"] or after["additionsReleased"]:
                    continue
                if any(after["attribution"][c] != before["attribution"].get(c)
                       for c in after["ridingAlong"]):
                    continue
                with self.subTest(chain=chain, seq=after["seq"]):
                    self.assertEqual(_published_stats(chain, after["seq"]),
                                     _published_stats(chain, before["seq"]))
                    self.assertEqual(_published_listing(chain, after["seq"]),
                                     _published_listing(chain, before["seq"]))
                    checked += 1
        self.assertEqual(checked, 9)

    def test_r1_the_withheld_removal_in_an_exact_tier(self):
        """Chain D, listing 11: B's one-card pack left the ledger alone
        after listing 9, where `common` is published EXACT. One account cannot
        make a removal cohort: B1 stays listed, vacant, still B's in the
        statistics — 3, 3, 1. Statistics from live holders would publish the
        sentinel pair, and another entry hash."""
        (row,) = [r for r in CHAINS["D"]["listingTrace"] if r["seq"] == 11]
        self.assertNotIn("B1", row["held"])
        self.assertEqual(row["pendingRemovals"], ["B1"])
        self.assertEqual(row["removalsReleased"], [])
        self.assertEqual(row["vacant"], ["B1"])
        self.assertEqual(row["attribution"]["B1"], "B")
        common = _published_stats("D", 11)[0]
        self.assertEqual((common["tier"], common["cards"], common["distinctHolders"],
                          common["topHolderCards"]), ("common", 3, 3, 1))
        self.assertEqual(_published_stats("D", 11), _published_stats("D", 9))
        live = row["liveHolderTierStats"][0]
        self.assertEqual((live["distinctHolders"], live["topHolderCards"]), (0, 0))
        (r0,) = [h for h in MANIFEST["hashVectors"]
                 if h["name"] == "chain-D-entry-11-with-live-holder-statistics"]
        self.assertNotEqual(r0["entryHash"], CHAIN_D[11]["entryHash"])
        # The withheld removals at 14 and 17 likewise: A2 and C1 vacant and still
        # A's and C's until 18 releases them. At 17 G1 joins `rare`, which is then
        # published EXACT (A, C, G: 3, 3, 1) — counting from live holders would
        # have left G alone and published the sentinel.
        rows = {r["seq"]: r for r in CHAINS["D"]["listingTrace"]}
        for seq in (14, 17):
            self.assertEqual(sorted(rows[seq]["vacant"]), ["A2", "C1"])
            self.assertEqual((rows[seq]["attribution"]["A2"], rows[seq]["attribution"]["C1"]),
                             ("A", "C"))
        rare = _published_stats("D", 17)[1]
        self.assertEqual((rare["tier"], rare["cards"], rare["distinctHolders"],
                          rare["topHolderCards"]), ("rare", 3, 3, 1))
        live = rows[17]["liveHolderTierStats"][1]
        self.assertEqual((live["distinctHolders"], live["topHolderCards"]), (0, 0))

    def test_restore_before_release_cancels_and_rides_along(self):
        """Chain D 13: B1's removal (11) was withheld; B1 is issued again (12, to
        A) before it released. It is no longer a removal, never becomes an
        addition, votes for neither, stays listed, and its leaf opens to A — the
        current legitimate holder — not to B."""
        rows = {r["seq"]: r for r in CHAINS["D"]["listingTrace"]}
        row = rows[13]
        self.assertNotIn("B1", row["pendingRemovals"])
        self.assertNotIn("B1", row["pendingAdditions"])
        self.assertIn("B1", row["ridingAlong"])
        self.assertEqual(row["qualifyingAdditionAccounts"], ["E"])
        self.assertEqual(row["attribution"]["B1"], "A")
        self.assertEqual(row["vacant"], [])
        document = parse_leaf_set(_read("L08", "leaf-set-13.json"))
        (b1,) = [l for l in document.leaves if _card_of(l.edition_id, l.serial_no) == "B1"]
        salt = bytes.fromhex(CHAIN_D[13]["salt"])
        opened = [a for a in ("A", "B")
                  if holder_commitment(5, ACCOUNTS[a]["verificationId"], salt, b1.edition_id,
                                       b1.serial_no, "daily_root") == b1.holder_commitment]
        self.assertEqual(opened, ["A"])

    def test_remove_then_readd_is_a_true_addition_and_waits(self):
        """Chain D 18 removes C1 publicly; 19 issues it again, to K; at 20 it is
        a true addition — the identity left the listing — and one account cannot
        make a cohort: withheld."""
        rows = {r["seq"]: r for r in CHAINS["D"]["listingTrace"]}
        self.assertIn("C1", rows[18]["removalsReleased"])
        self.assertNotIn("C1", _published_listing("D", 18))
        self.assertEqual(rows[20]["held"]["C1"], "K")
        self.assertEqual(rows[20]["pendingAdditions"], ["C1"])
        # R3: C1 was public before, so K's re-entry votes for nothing.
        self.assertEqual(rows[20]["qualifyingAdditionAccounts"], [])
        self.assertEqual(rows[20]["additionsReleased"], [])
        self.assertNotIn("C1", _published_listing("D", 20))

    def test_release_moves_membership_and_statistics_together(self):
        rows = {r["seq"]: r for r in CHAINS["D"]["listingTrace"]}
        self.assertEqual(rows[17]["qualifyingAdditionAccounts"], ["E", "G", "J"])
        self.assertEqual(rows[17]["additionsReleased"], ["E1", "G1", "J1"])
        self.assertNotEqual(_published_stats("D", 17), _published_stats("D", 14))
        self.assertEqual(_published_listing("D", 18), ["A1", "B1", "D1", "G1", "J1"])
        self.assertNotEqual(_published_stats("D", 18), _published_stats("D", 17))

    def test_content_hashes_are_the_current_holding_s(self):
        """§6.2n step 8 (R2 non-blocking 2): a listed card in H carries its
        holding's content hashes, and a card awaiting removal those it was last
        listed with — 1b12de0's meaning, restored."""
        for chain in ("C", "D", "P", "R"):
            for row in CHAINS[chain]["listingTrace"]:
                document = parse_leaf_set(_read(LISTING_DIR[chain], "leaf-set-%d.json" % row["seq"]))
                for leaf in document.leaves:
                    card = CARDS[_card_of(leaf.edition_id, leaf.serial_no)]
                    self.assertEqual("sha256:" + leaf.artwork_content_hash, card["artworkContentHash"])
                    self.assertEqual("sha256:" + leaf.metadata_content_hash,
                                     card["metadataContentHash"])

    def test_a_welcome_card_does_not_make_a_cohort(self):
        """Listing 7: A and B qualify, D holds only a welcome card — two accounts,
        nothing enters. Counting D would have released all four cards."""
        (row,) = [r for r in TRACE if r["seq"] == 7]
        self.assertEqual(row["qualifyingAdditionAccounts"], ["A", "B"])
        self.assertIn("D1", row["pendingAdditions"])
        self.assertEqual(row["additionsReleased"], [])
        self.assertEqual(_published_listing("C", 7), [])
        self.assertEqual(len({row["held"][c] for c in row["pendingAdditions"]}), FLOOR)

    def test_pack_a_entered_beside_two_other_customers_cards_and_never_alone(self):
        for row in TRACE:
            if "A1" in row["additionsReleased"]:
                self.assertGreaterEqual(len(row["qualifyingAdditionAccounts"]), FLOOR)
                self.assertGreaterEqual(len(row["additionsReleased"]), 4)
        self.assertEqual(_published_listing("C", 4), [])

    def test_no_public_file_carries_an_instant_on_a_listing_and_pack_a_s_is_nowhere(self):
        """The correlation that was measured: one instant across a pack's cards.
        No listing leaf has an issuedAt member, and pack A's instant — which A1
        and A2 share — is in no file a stranger is served (L01, L08)."""
        instant = str(INSTANTS["A1"])
        self.assertEqual(INSTANTS["A1"], INSTANTS["A2"])
        for vid in ("L01", "L08"):
            for name in os.listdir(_dir(vid)):
                raw = _read(vid, name).decode("utf-8")
                self.assertNotIn(instant, raw, name)
                if name.startswith("leaf-set-") and name != "leaf-set-1.json":
                    for leaf in json.loads(raw)["leaves"]:
                        self.assertNotIn("issuedAt", leaf)
        self.assertIn(instant, _read("L02", "leaf-set-2.json").decode("utf-8"))

    def test_every_vacant_leaf_is_opened_by_nobody_and_every_current_one_by_its_holder(self):
        opened = 0
        for chain in ("C", "D", "P", "R"):
            entries = {c["seq"]: c for c in CHAINS[chain]["entries"]}
            for row in CHAINS[chain]["listingTrace"]:
                seq = row["seq"]
                document = parse_leaf_set(_read(LISTING_DIR[chain], "leaf-set-%d.json" % seq))
                salt = bytes.fromhex(entries[seq]["salt"])
                for leaf in document.leaves:
                    card = _card_of(leaf.edition_id, leaf.serial_no)
                    by = [name for name, account in ACCOUNTS.items()
                          if holder_commitment(5, account["verificationId"], salt, leaf.edition_id,
                                               leaf.serial_no, row["entryType"])
                          == leaf.holder_commitment]
                    with self.subTest(chain=chain, seq=seq, card=card):
                        if card in row["vacant"]:
                            self.assertEqual(by, [])
                        else:
                            self.assertEqual(by, [row["attribution"][card]])
                            self.assertEqual(row["held"][card], row["attribution"][card])
                        opened += 1
        self.assertGreater(opened, 30)
        vacant = [(v["chain"], v["seq"], v["card"])
                  for chain in ("C", "D", "P", "R") for v in CHAINS[chain]["vacancies"]]
        self.assertEqual(vacant, [("C", 11, "A2"), ("C", 12, "A2"), ("D", 11, "B1"),
                                  ("D", 14, "A2"), ("D", 14, "C1"), ("D", 17, "A2"),
                                  ("D", 17, "C1"), ("P", 8, "X"), ("P", 8, "Y"),
                                  ("P", 13, "Q1"), ("P", 13, "Q2")])

    def test_a_vacant_leaf_s_proof_verifies_and_is_not_a_statement_of_holding(self):
        """A2 is listed in 11 and nobody holds it: its proof is the listing's, and
        the report says what a listing is."""
        report = _run("L01")
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        proof = json.loads(_read("L01", "proof-a2-at-11.json"))
        self.assertEqual(proof["leaf"]["holderCommitment"],
                         CHAINS["C"]["vacancies"][0]["holderCommitment"])
        (said,) = [l for l in report.lines if l.startswith("entry 11 is a format-5 daily_root")]
        for phrase in ("privacy-cohorted public LISTING", "not the live ledger", "may LAG",
                       "vacancy value", "shows nothing about who holds the card"):
            self.assertIn(phrase, said)


# ---------------------------------------------------------------------------
# The HTTPS route: an origin that seals every issuance document
# ---------------------------------------------------------------------------


class SealingOrigin:
    """Chain C as a 1.19 publisher serves it: the walk at version 2; every
    listing's leaf set and the genesis's; ``404`` for every ``card_issuance``'s
    leaf set and proof — sealed; and empty anchor bundles."""

    def __init__(self, test: unittest.TestCase, withhold_listing: int = 0,
                 issuance_status: int = 404, elements=None):
        self.elements = _elements() if elements is None else elements
        self.withhold_listing = withhold_listing
        self.issuance_status = issuance_status
        self.requested: List[str] = []
        original = fetch.http_get
        fetch.http_get = self.get
        test.addCleanup(setattr, fetch, "http_get", original)

    def get(self, url: str, timeout: float = 30.0, max_bytes: int = 0):
        parsed = urllib.parse.urlparse(url)
        self.requested.append(parsed.path + ("?" + parsed.query if parsed.query else ""))
        if parsed.path == "/api/transparency/entries":
            query = dict(urllib.parse.parse_qsl(parsed.query))
            head = int(query.get("headSeq", len(self.elements)))
            after = int(query["after"]) if "after" in query else None
            limit = int(query.get("limit", 1000))
            start = after or 0
            chunk = self.elements[start:min(start + limit, head)]
            last = chunk[-1]["seq"]
            page = {"entriesFormatVersion": 2, "headSeq": head, "after": after, "limit": limit,
                    "entries": chunk, "nextAfter": None if last == head else last}
            return json.dumps(page, separators=(",", ":")).encode("utf-8"), {}
        match = re.match(r"^/api/transparency/(leaf-sets|anchors)/(\d+)$", parsed.path)
        if match:
            seq = int(match.group(2))
            if match.group(1) == "anchors":
                bundle = {"bundleFormatVersion": 1, "anchors": [],
                          "entry": {"seq": seq, "entryHash": self.elements[seq - 1]["entryHash"]}}
                return scj_bytes(bundle), {}
            if (seq == 1 or seq in LISTING_SEQS) and seq != self.withhold_listing:
                body = _read("L01", "leaf-set-%d.json" % seq)
                return body, {"etag": '"%s"' % hashlib.sha256(body).hexdigest()}
            if seq in ISSUANCE_SEQS and self.issuance_status != 404:
                raise fetch.classify_status(self.issuance_status, url, b"")
        if parsed.path == "/api/transparency/proof":
            query = dict(urllib.parse.parse_qsl(parsed.query))
            if query.get("entry") == "9":
                return _read("L01", "proof-b1-at-9.json"), {}
            if int(query.get("entry", 0)) in ISSUANCE_SEQS and self.issuance_status != 404:
                raise fetch.classify_status(self.issuance_status, url, b"")
        raise fetch.classify_status(404, url, b'{"error":"No published leaf set for entry."}')


class TestSealedIssuanceEvidenceOverHttps(unittest.TestCase):
    def test_a_sealed_issuance_is_a_note_and_the_run_is_verified(self):
        origin = SealingOrigin(self)
        report = verify_artifacts(load_from_https(ORIGIN))
        self.assertIs(report.verdict(), Verdict.VERIFIED,
                      [f.render() for f in report.findings if f.kind is not Kind.NOTE])
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
        self.assertEqual(report.of_kind(Kind.AVAILABILITY), [])
        sealed = sorted(
            int(re.search(r"leaf-sets/(\d+)", f.where).group(1))
            for f in report.of_kind(Kind.NOTE) if "SEALED ISSUANCE EVIDENCE" in f.message
        )
        self.assertEqual(sealed, ISSUANCE_SEQS)
        for seq in ISSUANCE_SEQS:
            self.assertIn("/api/transparency/leaf-sets/%d" % seq, origin.requested)
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        self.assertEqual(report.counters["entry hashes reproduced"], 13)

    def test_control_a_listing_s_404_is_still_availability(self):
        """Discrimination: the sealed reading is the TYPE's. A whole-ledger leaf
        set the origin does not serve is a gap, exactly as before."""
        SealingOrigin(self, withhold_listing=9)
        report = verify_artifacts(load_from_https(ORIGIN))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        (gap,) = report.of_kind(Kind.AVAILABILITY)
        self.assertIn("leaf-sets/9", gap.where)
        self.assertEqual(len([f for f in report.of_kind(Kind.NOTE)
                              if "SEALED ISSUANCE EVIDENCE" in f.message]), len(ISSUANCE_SEQS))

    def test_control_only_a_404_is_sealed_a_503_is_still_availability(self):
        """Discrimination: §9.2 makes a 404 for an issuance document mean 'not
        served to the public'. A 503 says the publisher could not read its own
        records (§9.5) — a gap, whatever the entry's type."""
        SealingOrigin(self, issuance_status=503)
        report = verify_artifacts(load_from_https(ORIGIN))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        gaps = sorted(int(re.search(r"leaf-sets/(\d+)", f.where).group(1))
                      for f in report.of_kind(Kind.AVAILABILITY) if "leaf-sets/" in f.where)
        self.assertEqual(gaps, ISSUANCE_SEQS)
        self.assertEqual([f for f in report.of_kind(Kind.NOTE)
                          if "SEALED ISSUANCE EVIDENCE" in f.message], [])

    def test_a_sealed_issuance_proof_is_a_note_and_a_listing_proof_is_read(self):
        SealingOrigin(self)
        a2 = CARDS["A2"]
        b1 = CARDS["B1"]
        report = verify_artifacts(load_from_https(
            ORIGIN, proof_requests=[(a2["editionId"], a2["serialNo"], 3),
                                    (b1["editionId"], b1["serialNo"], 9)]))
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        notes = [f for f in report.of_kind(Kind.NOTE)
                 if "SEALED ISSUANCE EVIDENCE (§9.3" in f.message]
        self.assertEqual(len(notes), 1)
        self.assertIn("entry=3", notes[0].where)
        self.assertIs(report.conformance["C4"].status, Status.CHECKED)

    def test_control_a_503_for_an_issuance_proof_is_availability(self):
        """The proof path's sealed reading is a
        404's alone. A 503 for a card_issuance proof is a gap (§9.5)."""
        SealingOrigin(self, issuance_status=503)
        a2 = CARDS["A2"]
        report = verify_artifacts(load_from_https(
            ORIGIN, proof_requests=[(a2["editionId"], a2["serialNo"], 3)]))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        self.assertTrue(any("entry=3" in f.where for f in report.of_kind(Kind.AVAILABILITY)))
        self.assertEqual([f for f in report.of_kind(Kind.NOTE)
                          if "SEALED ISSUANCE EVIDENCE (§9.3" in f.message], [])

    def test_control_a_seq_claimed_by_two_types_is_not_sealed(self):
        """``sealed_issuance_seqs`` drops a seq
        any element claims with another type — when the published entries
        disagree, asking is the side that hides nothing, so its 404 stays
        availability."""
        elements = _elements()
        clash = copy.deepcopy(next(e for e in elements if e["seq"] == 9))
        clash.update(seq=3, entryType="daily_root")
        self.assertEqual(fetch.sealed_issuance_seqs({"entries": elements}), set(ISSUANCE_SEQS))
        both = elements[:3] + [clash] + elements[3:]
        self.assertEqual(fetch.sealed_issuance_seqs({"entries": both}),
                         set(ISSUANCE_SEQS) - {3})
        self.assertEqual(fetch.sealed_issuance_seqs({"entries": [clash] + elements}),
                         set(ISSUANCE_SEQS) - {3})

    def test_c3_counts_the_sealed_apart(self):
        """§12 (review non-blocking 8): sealed issuance leaf sets are counted in
        C3's line and the counters, apart from every outcome."""
        SealingOrigin(self)
        report = verify_artifacts(load_from_https(ORIGIN))
        self.assertIn("%d card_issuance leaf set(s) sealed (§9.2)" % len(ISSUANCE_SEQS),
                      report.conformance["C3"].detail)
        self.assertIn("NOT checked", report.conformance["C3"].detail)
        self.assertEqual(report.counters["card_issuance leaf sets sealed"], len(ISSUANCE_SEQS))
        local = _run("L01")
        self.assertNotIn("sealed", local.conformance["C3"].detail)

    def test_control_a_404_for_a_proof_against_a_listing_is_availability(self):
        SealingOrigin(self)
        b1 = CARDS["B1"]
        report = verify_artifacts(load_from_https(
            ORIGIN, proof_requests=[(b1["editionId"], b1["serialNo"], 11)]))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        (gap,) = report.of_kind(Kind.AVAILABILITY)
        self.assertIn("entry=11", gap.where)


# ---------------------------------------------------------------------------
# SPEC 1.18's verifier, recorded; and what this repository says
# ---------------------------------------------------------------------------


class TestTheRecordedWitness(unittest.TestCase):
    def test_1_18_never_reads_an_honest_1_19_vector_as_failed(self):
        """Recorded, not re-run: the verifier, unchanged,
        read every honest vector INCOMPLETE — capability, never integrity — and
        FAILED only where an element it can read was changed."""
        self.assertIn("It is a measurement, recorded once", MANIFEST["spec118Witness"])
        failed = []
        for vector in MANIFEST["vectors"]:
            witness = vector["spec118Witness"]
            with self.subTest(vector=vector["id"]):
                if vector["expect"]["verdict"] == "VERIFIED":
                    self.assertEqual(witness["verdict"], "INCOMPLETE")
                    self.assertEqual(witness["exit"], 2)
                    self.assertEqual(witness["integrity"], 0)
                    self.assertGreater(witness["capability"], 0)
                self.assertNotEqual(witness["verdict"], "VERIFIED")
            if witness["verdict"] == "FAILED":
                failed.append(vector["id"])
        self.assertEqual(failed, ["L03a", "L03b", "L07"])

    def test_the_spec_records_the_same_column(self):
        spec = _section("### 13.24", "**What these catch.**")
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                (row,) = [l for l in spec.splitlines()
                          if l.startswith("| **%s** |" % vector["id"])]
                cells = [c.strip() for c in row.strip("|").split("|")]
                self.assertEqual(cells[-2], vector["expect"]["verdict"])
                self.assertEqual(cells[-1], vector["spec118Witness"]["verdict"])

    def test_the_spec_s_chain_table_is_the_manifest_s(self):
        spec = _section("### 13.24", "**B1's leaf in listing 9")
        for seq, entry in CHAIN.items():
            with self.subTest(seq=seq):
                self.assertIn("| %d | %d | `%s` | `%s` | `%s` |" % (
                    seq, entry["formatVersion"], entry["entryType"], entry["entryHash"],
                    entry["merkleRoot"]), spec)


class TestWhatIsShipped(unittest.TestCase):
    def test_the_version(self):
        spec = _spec()
        # 1.20 (the draw reschedule) moved the version and put its box first,
        # and 1.21 (the Unicode form of hashed text) after it.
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
        self.assertIn("**Version:** 1.37.", spec[:200])
        self.assertRegex(spec, r"(?m)^\| 1\.19 \| ")
        self.assertIn("SPEC 1.37", Report(source="x").render().splitlines()[1])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--dir", _dir("L01"), "--json"])
        self.assertEqual(json.loads(out.getvalue())["verdict"], "VERIFIED")

    def test_the_spec_says_what_the_build_does(self):
        spec = _spec()
        self.assertIn("### 6.2n The privacy-cohorted listing (entry format 5) (1.19)", spec)
        self.assertIn("| 5 | `daily_root` | **5** — no `issuedAt` (§3.2, §6.2n)", spec)
        self.assertIn("| 5 | `correction` | **5** — no `issuedAt` (§3.2, §6.2n)", spec)
        self.assertIn("If **at least three distinct accounts** count towards the removal floor", spec)
        self.assertIn("**A card in both `B` and `V` rides along**", spec)
        self.assertIn("**Holder changes are not membership changes", spec)
        self.assertNotIn("**A change of holder is a removal and an addition.**", spec)
        self.assertNotIn("and only when the answer is yes", spec)
        self.assertIn("**and fresh**: an identity that no earlier whole-ledger entry of the chain", spec)
        self.assertIn("**votes\n   for nothing**", spec)
        self.assertIn("**Removals\nare not judged by freshness**", spec)
        self.assertIn("**The statistics describe the public attribution.**", spec)
        self.assertIn("**Three accounts\nis a floor, not anonymity.**", spec)
        self.assertNotIn("and no\nfurther", spec)
        self.assertNotIn("and no further", spec)
        self.assertIn("**The floor is three, and it is the format's.**", spec)
        self.assertIn("**A leaf-format-5 leaf object carrying a member\nnamed `issuedAt` is "
                      "malformed**", spec)
        self.assertIn("a verifier reads a `404` for any\n  `card_issuance`'s leaf set as sealed "
                      "issuance evidence", spec)

    def test_limit_16_and_the_restated_limits(self):
        # 17 since SPEC 1.22 added the metadata limit after this one, and 18 since
        # SPEC 1.23 added the supply limit, and 19 since SPEC 1.24 added the limit on a
        # recomputed ranking and an inclusion answer, 20 since SPEC 1.32 added the
        # limit on a pack line, and 21 since SPEC 1.34 added the limit on a pull rate.
        self.assertEqual(len(LIMITS), 21)
        sixteen = " ".join(next(t for t in LIMITS if t.startswith("16.")).split())
        for phrase in ("PRIVACY-COHORTED LISTING, NOT THE LIVE LEDGER", "three distinct customer",
                       "LAG", "VACANCY VALUE", "listing presence is not current ownership",
                       "absence is not non-ownership", "leafCount is the listing's size",
                       "THE STATISTICS MOVE WITH THE LISTING",
                       "describe the published state, not today's holdings",
                       "THREE ACCOUNTS IS A FLOOR, NOT ANONYMITY",
                       "ONLY CARDS THAT VISIBLY MOVE VOTE",
                       "a re-entry, which anyone can subtract, enters with a cohort and is no cover"):
            self.assertIn(phrase, sixteen)
        fifteen = " ".join(next(t for t in LIMITS if t.startswith("15.")).split())
        self.assertIn("NOT OWED TO THE PUBLIC", fifteen)
        self.assertNotIn("availability, which says nothing about the record", fifteen)
        self.assertIn("16. **A format-5 whole-ledger entry commits a privacy-cohorted listing",
                      _spec())

    def test_the_stale_publisher_sentences_are_gone(self):
        """§0.3, §12 and the report's ceiling: the
        publisher wrote every new card_issuance at entry format 5."""
        from verifier.report import NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER as ceiling
        self.assertNotIn("does not yet write format 5", ceiling)
        # The ceiling names no entry format since the live site was measured: §0.3's
        # table and §12's rows do.
        self.assertNotIn("entry format", ceiling)
        spec = _spec()
        self.assertIn("**What was read from the publisher's source.**", spec)
        self.assertNotIn("and the publisher does not write it yet — §12)", spec)
        self.assertIn("**Measured on the live site, 2026-12-31.**", spec)


if __name__ == "__main__":
    unittest.main()
