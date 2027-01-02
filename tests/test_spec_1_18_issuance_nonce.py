"""SPEC 1.18 — entry format 5, the issuance's leaf nonce, and §13.23's vectors.

The guess leaf format 4 closes, reproduced synthetically: the holder of an
uncertified pack recovering their cards from a format-4 ``card_issuance``: the
entry publishes its ``merkleRoot`` and ``salt`` at issuance, and every input to
its one leaf is public or enumerable except ``holderCommitment``, which the
holder computes from their own ``verificationId``. So each candidate card hashed
and compared with the root finds theirs.

1.18 changes what the root commits, not what the entry publishes: a
``card_issuance`` at entry format 5 commits a leaf at LEAF format 4, which ends
with the issuance's 32 random bytes, ``leafNonce`` (§3.2, §6.2m). The entry is
served whole and checked like any entry from the moment it is written; its card
is checked only once its leaf set or proof is published.

This module:

* points the verifier at every directory of ``fixtures/spec-1.18/`` and holds it
  to ``MANIFEST.json`` — verdicts, problem counts, classes, borrowed bytes;
* hashes every preimage the manifest lists, segment by segment, again with
  ``hashlib``, and asks this package's encoders for the same bytes — the
  segments are labelled so a reader can hold each byte to the prose by hand;
* pins leaf format 4's encoding and its refusals, and entry format 5's rules;
* runs **that attack** with this package's own leaf encoder and hash —
  the actual candidate-hashing route — against the vectors and against packs it
  issues itself, with its positive controls: it recovers a format-4 card, no
  format-5 card without the nonce, the disclosed card with it, and every card
  again under three in-suite mutants of the construction (the nonce dropped,
  derived from a public value, or served on the entry);
* runs the HTTPS path against an origin that answers a not-yet-disclosed leaf
  set ``404``, as the publisher's gate does: availability, never integrity;
* checks the recorded SPEC 1.17 witness, and that no placeholder vocabulary of
  the replaced 1.18 draft survives in what this repository ships.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import io
import json
import os
import re
import secrets
import struct
import sys
import unittest
import urllib.parse
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import fetch  # noqa: E402
from verifier import proof as proofs  # noqa: E402
from verifier.__main__ import _INTEGRITY_CATEGORIES, verify_artifacts  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import (  # noqa: E402
    CLOSED_ENTRY_FORMATS,
    ENTRY_FORMAT_VERSIONS,
    ENTRY_TYPES_BY_FORMAT,
    MALFORMED,
    OPEN_ENTRY_FORMATS,
    SUPPORTED,
    UNSUPPORTED_FORMAT,
    UNSUPPORTED_TYPE,
    Entry,
    EntryError,
    classify_entry,
    entry_hash,
    entry_preimage,
    leaf_format_for,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.commitment import COMMITMENT_VERSIONS, holder_commitment  # noqa: E402
from verifier.fetch import ArtifactSet, LoadedDocument, load_from_directory, load_from_https  # noqa: E402
from verifier.hashes import BARE_ONLY_FIELDS  # noqa: E402
from verifier.leaf import (  # noqa: E402
    LEAF_FIELDS_WITH_NONCE,
    LEAF_FORMAT_VERSIONS,
    NONCE_LEAF_FORMATS,
    Leaf,
    LeafError,
    encode_leaf,
    parse_leaf,
)
from verifier.leafset import (  # noqa: E402
    BOUND,
    FAILED as LEAF_SET_FAILED,
    LeafSetDocument,
    LeafSetError,
    parse_leaf_set,
    verify_leaf_set,
)
from verifier.merkle import leaf_hash  # noqa: E402
from verifier.report import LIMITS, SPEC_VERSION, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.18")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))
BY_ID = {v["id"]: v for v in MANIFEST["vectors"]}
UNIVERSE = MANIFEST["universe"]
HOLDERS = MANIFEST["holders"]
WINDOW_MS = MANIFEST["attackTiming"]["windowMs"]
DISCLOSED = MANIFEST["disclosedLeaves"]


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def _section(start: str, end: str) -> str:
    text = _spec()
    at = text.index(start)
    return text[at:text.index(end, at + len(start))]


def _dir(vid: str) -> str:
    return os.path.join(VECTORS, BY_ID[vid]["dir"])


def _run(vid: str):
    return verify_artifacts(load_from_directory(_dir(vid)))


def _texts(report, kind) -> List[str]:
    return [f.message for f in report.of_kind(kind)]


def _elements(vid: str) -> List[Dict[str, Any]]:
    """The run a directory's pages (or its single document) carry, as received."""
    directory = _dir(vid)
    names = sorted(
        (n for n in os.listdir(directory) if re.fullmatch(r"entries-\d+\.json", n)),
        key=lambda n: int(n.split("-")[1].split(".")[0]),
    )
    if not names:
        with open(os.path.join(directory, "entries.json"), "rb") as handle:
            return json.load(handle)["entries"]
    elements: List[Dict[str, Any]] = []
    for name in names:
        with open(os.path.join(directory, name), "rb") as handle:
            elements.extend(json.load(handle)["entries"])
    return elements


def _u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def _lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


# ---------------------------------------------------------------------------
# §13.23's vectors, against the manifest
# ---------------------------------------------------------------------------


class TestTheVectors(unittest.TestCase):
    def test_every_file_is_the_manifest_s_bytes(self):
        for vector in MANIFEST["vectors"]:
            for name, digest in vector["files"].items():
                with self.subTest(vector=vector["id"], file=name):
                    with open(os.path.join(_dir(vector["id"]), name), "rb") as handle:
                        self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest)
            listed = set(vector["files"])
            present = set(os.listdir(_dir(vector["id"])))
            self.assertEqual(present, listed, vector["id"])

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
                    words = phrase.split()
                    self.assertTrue(
                        any(all(w in p.render() for w in words) for p in integrity),
                        "%r not among %r" % (phrase, [p.render() for p in integrity]),
                    )
                for want in expect.get("entries", []):
                    (entry,) = [e for e in entries if e.seq == want["seq"]]
                    kind = classify_entry(entry).kind
                    self.assertEqual(
                        kind,
                        {"SUPPORTED": SUPPORTED, "UNSUPPORTED_TYPE": UNSUPPORTED_TYPE,
                         "MALFORMED": MALFORMED}[want["cls"]],
                        want,
                    )
                    if want.get("hash") == "REPRODUCES":
                        self.assertEqual(entry_hash(entry), entry.entry_hash)
                    if "leafFormat" in want:
                        self.assertEqual(
                            leaf_format_for(entry.format_version, entry.entry_type),
                            want["leafFormat"],
                        )

    def test_every_leaf_set_and_proof_outcome(self):
        for vector in MANIFEST["vectors"]:
            expect = vector["expect"]
            if not expect.get("leafSets") and not expect.get("proofs"):
                continue
            with self.subTest(vector=vector["id"]):
                artifacts = load_from_directory(_dir(vector["id"]))
                entries, _r, _n = parse_entries(artifacts.entries.parsed)
                by_seq = {e.seq: e for e in entries}
                for want in expect.get("leafSets", []):
                    with open(os.path.join(_dir(vector["id"]), want["file"]), "rb") as handle:
                        raw = handle.read()
                    if want["outcome"] == "MALFORMED":
                        with self.assertRaises(LeafSetError):
                            parse_leaf_set(raw, want["file"])
                        continue
                    document = parse_leaf_set(raw, want["file"])
                    result = verify_leaf_set(document, by_seq.get(document.seq))
                    self.assertEqual(
                        result.outcome,
                        {"BOUND": BOUND, "FAILED": LEAF_SET_FAILED}[want["outcome"]],
                        [f.render() for f in result.findings],
                    )
                    if "recomputedRoot" in want:
                        self.assertEqual(result.recomputed_root, want["recomputedRoot"])
                    if "leafFormat" in want:
                        self.assertEqual(document.leaf_format_version, want["leafFormat"])
                for want in expect.get("proofs", []):
                    with open(os.path.join(_dir(vector["id"]), want["file"]), "rb") as handle:
                        payload = json.load(handle)
                    result = proofs.classify_proof(payload, by_seq, True, {}, want["file"])
                    self.assertEqual(result.proof_class, want["cls"].lower(),
                                     [f.render() for f in result.findings])

    def test_borrowed_bytes_are_byte_for_byte(self):
        """N05's documents are V05's, N08a's E01's, and N10's pages N02's: the
        entry a later disclosure binds to is the one first published, unchanged."""
        checked = 0
        for vector in MANIFEST["vectors"]:
            for name, source in vector["expect"].get("sameBytesAs", {}).items():
                with self.subTest(vector=vector["id"], file=name):
                    with open(os.path.join(_dir(vector["id"]), name), "rb") as mine:
                        with open(os.path.join(ROOT, source), "rb") as theirs:
                            self.assertEqual(mine.read(), theirs.read())
                    checked += 1
        self.assertGreaterEqual(checked, 7)

    def test_n10_is_n02_s_walk_with_two_documents_more(self):
        n02, n10 = set(os.listdir(_dir("N02"))), set(os.listdir(_dir("N10")))
        self.assertEqual(n10 - n02, {"leaf-set-5.json", "proof-card-p1.json"})
        self.assertTrue(n02 <= n10)

    def test_n09_s_elements_are_n02_s_and_one_more(self):
        """A later walk pins a later head, so its pages are other documents; the
        elements they carry are the same ones, member for member."""
        self.assertEqual(_elements("N09")[:5], _elements("N02"))
        self.assertEqual(len(_elements("N09")), 6)

    def test_no_public_file_carries_an_undisclosed_nonce(self):
        """N02 and N09: no element of any page carries a leafNonce, and a
        leafNonce appears only in a disclosed leaf set or proof — P1's, whose
        nonce is nowhere in N02 at all, in hex or in raw bytes."""
        p1 = DISCLOSED["P1"]["leafNonce"]
        for vid in ("N02", "N09"):
            with self.subTest(vector=vid):
                for element in _elements(vid):
                    self.assertNotIn("leafNonce", element)
                for name in os.listdir(_dir(vid)):
                    with open(os.path.join(_dir(vid), name), "rb") as handle:
                        raw = handle.read()
                    if b"leafNonce" in raw:
                        self.assertIn(name, ("leaf-set-5.json", "proof-card-p1.json"))
                        self.assertIn(p1.encode("ascii"), raw)
        for name in os.listdir(_dir("N02")):
            with open(os.path.join(_dir("N02"), name), "rb") as handle:
                raw = handle.read()
            self.assertNotIn(p1.encode("ascii"), raw)
            self.assertNotIn(bytes.fromhex(p1), raw)

    def test_before_disclosure_the_card_is_not_reported_as_checked(self):
        """N02: every entry hash recomputed (C1) and the chain checked (C2); no
        leaf set and no proof, so C3 and C4 are NOT EXERCISED — never checked —
        and each format-5 issuance is said, by name, to show no card."""
        report = _run("N02")
        self.assertIs(report.conformance["C1"].status, Status.CHECKED)
        self.assertIs(report.conformance["C2"].status, Status.CHECKED)
        self.assertIs(report.conformance["C3"].status, Status.NOT_EXERCISED)
        self.assertIs(report.conformance["C4"].status, Status.NOT_EXERCISED)
        lines = " ".join(report.lines)
        for seq in (3, 4, 5):
            self.assertIn("entry %d's root is the hash of a leaf-format-4 leaf" % seq, lines)
        self.assertIn("shows nothing about which card it commits", lines)
        self.assertNotIn("entry 2's root is the hash of a leaf-format-4 leaf", lines)
        # A format-5 issuance's issuedAt is in its leaf, which the public is not
        # owed: the observation must not call it public, as format 4's does.
        # ("published only once the issuance is disclosed" until SPEC 1.19 sealed
        # a pack's issuance documents from the public, §9.2.)
        for seq in (3, 4, 5):
            (said,) = [l for l in report.lines if l.startswith("entry %d is a format-5" % seq)]
            self.assertNotIn("in the clear", said)
            self.assertIn("which the public is not owed", said)
        (four,) = [l for l in report.lines if l.startswith("entry 2 is a format-4")]
        self.assertIn("published in the clear", four)
        # And no finding of any kind but notes: an undisclosed card is not a gap.
        self.assertEqual(
            [f for f in report.findings if f.kind is not Kind.NOTE], [],
        )

    def test_the_supersession_restates_five_1_7_vectors_and_nothing_more(self):
        moved = MANIFEST["supersedes"]["vectors"]
        self.assertEqual(sorted(moved), ["V08", "V11c", "V11d", "V12d", "V12e"])
        for vid, expect in moved.items():
            with self.subTest(vector=vid):
                (element,) = [e for e in expect["entries"] if e["seq"] == 2]
                self.assertEqual(element["cls"], "UNSUPPORTED_TYPE")
                self.assertEqual(element["formatVersion"], 5)


# ---------------------------------------------------------------------------
# The values, rebuilt from the prose and then asked of this package
# ---------------------------------------------------------------------------


def _segments(name: str) -> bytes:
    return b"".join(bytes.fromhex(s["hex"]) for s in MANIFEST["hashVectors"][name]["segments"])


class TestTheValuesFromTheProse(unittest.TestCase):
    def test_w_s_commitment(self):
        vector = MANIFEST["hashVectors"]["holder-W"]
        self.assertEqual(hashlib.sha256(_segments("holder-W")).hexdigest(), vector["holderCommitment"])
        leaf = DISCLOSED["W"]
        salt = bytes(range(0x30, 0x50))
        self.assertEqual(
            holder_commitment(5, HOLDERS["W"]["verificationId"], salt, leaf["editionId"],
                              leaf["serialNo"], entry_type="card_issuance"),
            vector["holderCommitment"],
        )

    def test_w_s_leaf_is_204_bytes_and_the_package_encodes_it_byte_for_byte(self):
        vector = MANIFEST["hashVectors"]["leaf-W"]
        prose = _segments("leaf-W")
        self.assertEqual(len(prose), 204)
        self.assertEqual(vector["bytes"], 204)
        self.assertEqual(hashlib.sha256(b"\x00" + prose).hexdigest(), vector["leafHash"])
        leaf, _notes = parse_leaf(DISCLOSED["W"], leaf_format=4)
        self.assertEqual(encode_leaf(leaf, 4), prose)
        self.assertEqual(leaf_hash(encode_leaf(leaf, 4)).hex(), vector["leafHash"])
        # The last 36 bytes: u32(32) and the nonce's 32 RAW bytes.
        self.assertEqual(prose[-36:], b"\x00\x00\x00\x20" + bytes.fromhex(leaf.leaf_nonce))
        self.assertEqual(prose[:4], b"\x00\x00\x00\x04")

    def test_the_leaf_set_and_the_proof_carry_one_leaf_and_encode_it_alike(self):
        """§7.1 and §8 draw the same leaf object; read from either document at leaf
        format 4 it is the same leaf, the same 204 bytes, the same hash — the one
        the entry's root is."""
        for vid, leaf_set_name, proof_name, seq in (
            ("N01", "leaf-set-2.json", "proof-card-w.json", 2),
            ("N10", "leaf-set-5.json", "proof-card-p1.json", 5),
        ):
            with self.subTest(vector=vid):
                with open(os.path.join(_dir(vid), leaf_set_name), "rb") as handle:
                    (from_set,) = parse_leaf_set(handle.read()).leaves
                with open(os.path.join(_dir(vid), proof_name), "rb") as handle:
                    from_proof = proofs.parse_proof(json.load(handle)).leaf
                self.assertEqual(from_set, from_proof)
                self.assertIsNotNone(from_set.leaf_nonce)
                self.assertEqual(encode_leaf(from_set, 4), encode_leaf(from_proof, 4))
                (entry,) = [e for e in _elements(vid) if e["seq"] == seq]
                self.assertEqual(leaf_hash(encode_leaf(from_set, 4)).hex(), entry["merkleRoot"])

    def test_p1_s_leaf(self):
        vector = MANIFEST["hashVectors"]["leaf-P1"]
        leaf, _notes = parse_leaf(DISCLOSED["P1"], leaf_format=4)
        self.assertEqual(encode_leaf(leaf, 4), _segments("leaf-P1"))
        self.assertEqual(leaf_hash(encode_leaf(leaf, 4)).hex(), vector["leafHash"])

    def test_the_format_5_preimage_is_format_4_s_but_for_the_version_word(self):
        for name in ("entry-W", "entry-Q1"):
            with self.subTest(vector=name):
                vector = MANIFEST["hashVectors"][name]
                prose = _segments(name)
                self.assertEqual(len(prose), 168)
                self.assertEqual(hashlib.sha256(prose).hexdigest(), vector["entryHash"])
                (element,) = [
                    e for chain in ("A", "L") for e in MANIFEST["chains"][chain]
                    if e["entryHash"] == vector["entryHash"]
                ]
                (full,) = [
                    x for vid in ("N01", "N02") for x in _elements(vid)
                    if x["entryHash"] == element["entryHash"]
                ]
                entry = parse_entry(full)
                self.assertEqual(entry_preimage(entry), prose)
                as_four = parse_entry(dict(full, formatVersion=4))
                four = entry_preimage(as_four)
                differ = [i for i in range(168) if four[i] != prose[i]]
                # The version word, u32 at offset 15+32+32+8+8+8 = 103, last byte.
                self.assertEqual(differ, [106])
                self.assertEqual(prose[103:107], b"\x00\x00\x00\x05")
        self.assertEqual(
            entry_hash(parse_entry(dict(next(x for x in _elements("N01") if x["seq"] == 2),
                                        formatVersion=4))),
            MANIFEST["hashVectors"]["entry-W"]["asFormat4"],
        )

    def test_the_mistakes_table(self):
        """§13.23's wrong values, each the encoding a careless reader produces."""
        spec = _section("### 13.23", "**Chain L.**")
        nonce = DISCLOSED["W"]["leafNonce"]
        good = _segments("leaf-W")
        head = good[:-36]
        as_text = head + _lp(nonce.encode("ascii"))
        no_prefix = head + bytes.fromhex(nonce)
        for wrong in (as_text, no_prefix):
            digest = hashlib.sha256(b"\x00" + wrong).hexdigest()
            self.assertIn(digest, spec)
            self.assertNotEqual(digest, MANIFEST["hashVectors"]["leaf-W"]["leafHash"])
        format_3 = MANIFEST["hashVectors"]["leaf-W-without-its-nonce-at-leaf-format-3"]["leafHash"]
        self.assertIn(format_3, spec)
        self.assertIn(MANIFEST["hashVectors"]["entry-W"]["asFormat4"], spec)
        stripped = {k: v for k, v in DISCLOSED["W"].items() if k != "leafNonce"}
        leaf, _ = parse_leaf(stripped, leaf_format=3)
        self.assertEqual(leaf_hash(encode_leaf(leaf, 3)).hex(), format_3)


# ---------------------------------------------------------------------------
# Leaf format 4 (§3.1, §3.2)
# ---------------------------------------------------------------------------


GOOD_LEAF = {k: v for k, v in DISCLOSED["W"].items() if k not in ("leafFormat", "leafHash")}


class TestLeafFormatFour(unittest.TestCase):
    def test_the_tables(self):
        # (1, 2, 3, 4) until SPEC 1.19 defined leaf format 5, the listing's leaf
        # (§6.2n), which carries no nonce: NONCE_LEAF_FORMATS is unchanged.
        self.assertEqual(LEAF_FORMAT_VERSIONS, (1, 2, 3, 4, 5))
        self.assertEqual(NONCE_LEAF_FORMATS, (4,))
        self.assertEqual(
            LEAF_FIELDS_WITH_NONCE,
            ("artworkContentHash", "editionId", "holderCommitment", "issuedAt", "leafNonce",
             "metadataContentHash", "serialNo"),
        )
        self.assertIn("leafNonce", BARE_ONLY_FIELDS)

    def test_every_bit_of_the_nonce_reaches_the_root(self):
        """Load-bearing, measured: flipping any one of the nonce's 256 bits
        moves the leaf hash — so the root commits all of it."""
        leaf, _ = parse_leaf(GOOD_LEAF, leaf_format=4)
        base = leaf_hash(encode_leaf(leaf, 4))
        nonce = bytearray(bytes.fromhex(leaf.leaf_nonce))
        seen = {base}
        for bit in range(256):
            flipped = bytearray(nonce)
            flipped[bit // 8] ^= 1 << (bit % 8)
            other = dataclasses.replace(leaf, leaf_nonce=bytes(flipped).hex())
            seen.add(leaf_hash(encode_leaf(other, 4)))
        self.assertEqual(len(seen), 257)

    def test_the_nonce_is_required_at_leaf_format_4_and_held_to_its_form(self):
        for bad in (None, 0, 7, True, "", "ab" * 31, "ab" * 33, "AB" * 32, "ab" * 31 + "aB",
                    "sha256:" + "ab" * 32, "0x" + "ab" * 31, " " + "ab" * 32, "ab" * 32 + "\n",
                    "zz" * 32, ["ab" * 32], {"hex": "ab" * 32}):
            with self.subTest(bad=bad):
                with self.assertRaises(LeafError):
                    parse_leaf(dict(GOOD_LEAF, leafNonce=bad), leaf_format=4)
        with self.assertRaises(LeafError) as caught:
            parse_leaf({k: v for k, v in GOOD_LEAF.items() if k != "leafNonce"}, leaf_format=4)
        self.assertIn("leafNonce", str(caught.exception))

    def test_at_leaf_format_3_it_is_not_a_field(self):
        """A member of that name on a leaf read at leaf format 3 is one the
        format does not define: noted, never read, never encoded."""
        leaf, notes = parse_leaf(GOOD_LEAF, leaf_format=3)
        self.assertIsNone(leaf.leaf_nonce)
        self.assertTrue(any("leafNonce" in note for note in notes))
        self.assertEqual(len(encode_leaf(leaf, 3)), 168)

    def test_the_encoder_refuses_in_both_directions(self):
        with_nonce, _ = parse_leaf(GOOD_LEAF, leaf_format=4)
        without = dataclasses.replace(with_nonce, leaf_nonce=None)
        with self.assertRaises(LeafError):
            encode_leaf(without, 4)
        for leaf_format in (1, 2, 3):
            with self.subTest(leaf_format=leaf_format):
                with self.assertRaises(LeafError):
                    encode_leaf(with_nonce, leaf_format)

    def test_a_hand_built_document_without_its_nonce_ends_in_a_class(self):
        """§8.2's rule, and §7's: a document a parser never produced still ends in
        a class, never an exception."""
        artifacts = load_from_directory(_dir("N01"))
        entries, _r, _n = parse_entries(artifacts.entries.parsed)
        entry = entries[1]
        leaf, _ = parse_leaf(GOOD_LEAF, leaf_format=4)
        document = LeafSetDocument(
            seq=2, entry_hash=entry.entry_hash, merkle_root=entry.merkle_root, leaf_count=1,
            leaf_format_version=4, leaf_set_format_version=1, published_at=entry.published_at,
            salt_hex=entry.salt_hex, leaves=[dataclasses.replace(leaf, leaf_nonce=None)],
            raw=b"", digest_hex="",
        )
        result = verify_leaf_set(document, entry)
        self.assertEqual(result.outcome, LEAF_SET_FAILED)
        with open(os.path.join(_dir("N01"), "proof-card-w.json"), "rb") as handle:
            parsed = proofs.parse_proof(json.load(handle))
        parsed.leaf = dataclasses.replace(parsed.leaf, leaf_nonce=None)
        result = proofs.verify_proof(parsed, {1: entries[0], 2: entry}, True)
        self.assertEqual(result.proof_class, proofs.MALFORMED)


# ---------------------------------------------------------------------------
# Entry format 5 (§0.3, §0.5, §6.2c, §6.2d, §6.2e)
# ---------------------------------------------------------------------------


def _w_element(**over) -> Dict[str, Any]:
    element = dict(next(x for x in _elements("N01") if x["seq"] == 2))
    element.update(over)
    return element


class TestEntryFormatFive(unittest.TestCase):
    def test_the_tables(self):
        # SPEC 1.23 added format 6, open beside 4 and 5; nothing at 5 moved.
        self.assertEqual(ENTRY_FORMAT_VERSIONS, (1, 2, 3, 4, 5, 6))
        self.assertEqual(OPEN_ENTRY_FORMATS, (4, 5, 6))
        self.assertEqual(CLOSED_ENTRY_FORMATS, (1, 2, 3))
        # ("card_issuance",) until SPEC 1.19 implemented the two whole-ledger
        # types at format 5 (§6.2n); the card_issuance row is unchanged.
        self.assertEqual(ENTRY_TYPES_BY_FORMAT[5], ("card_issuance", "daily_root", "correction"))
        self.assertEqual(leaf_format_for(5, "card_issuance"), 4)
        self.assertEqual(leaf_format_for(4, "card_issuance"), 3)
        # A format-6 card_issuance uses the same v2 construction (SPEC 1.23, §0.3).
        self.assertEqual(COMMITMENT_VERSIONS, (1, 2, 3, 4, 5, 6))

    def test_draw_open_seq_is_required_at_format_5(self):
        self.assertIs(classify_entry(parse_entry(_w_element())).kind, SUPPORTED)
        absent = {k: v for k, v in _w_element().items() if k != "drawOpenSeq"}
        self.assertIs(classify_entry(parse_entry(absent)).kind, MALFORMED)
        self.assertIn("MUST publish drawOpenSeq", classify_entry(parse_entry(absent)).why)
        for bad in (1, 2, -1):
            with self.subTest(drawOpenSeq=bad):
                self.assertIs(classify_entry(parse_entry(_w_element(drawOpenSeq=bad))).kind, MALFORMED)
        for bad in (None, "0", 0.0, True):
            with self.subTest(drawOpenSeq=bad):
                with self.assertRaises(EntryError):
                    parse_entry(_w_element(drawOpenSeq=bad))

    def test_format_4_still_reads_an_absent_draw_open_seq_as_its_0(self):
        """§6.2e's absent row, unchanged at format 4: §13.12's V04 is the vector."""
        report = verify_artifacts(load_from_directory(
            os.path.join(ROOT, "fixtures", "spec-1.7", "v04-format4-card-issuance")))
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        self.assertTrue(any("PUBLISHER CONFORMANCE" in t for t in _texts(report, Kind.NOTE)))

    def test_format_5_holds_format_4_s_issuance_rules(self):
        for over in ({"leafCount": 2}, {"leafCount": 0}, {"tierStats": None},
                     {"tierStats": [{"tier": "common", "cards": 1, "distinctHolders": 0,
                                     "topHolderCards": 0, "companyCards": 0}]},
                     {"correctsSeq": 1}, {"correctionReason": "x"}, {"salt": "ab" * 15}):
            with self.subTest(over=over):
                try:
                    entry = parse_entry(_w_element(**over))
                except EntryError:
                    continue
                self.assertIs(classify_entry(entry).kind, MALFORMED)

    def test_the_registry_at_format_5(self):
        """Registered and not implemented, or unregistered at the open format 5:
        an unsupported type, capability — never malformed, never a pass.
        ``daily_root`` and ``correction`` left this list at SPEC 1.19, which
        implements both at format 5 (§6.2n)."""
        for entry_type in ("draw_open", "draw_digital_close",
                           "draw_snapshot", "draw_void", "example_future_type"):
            with self.subTest(entry_type=entry_type):
                entry = parse_entry(_w_element(entryType=entry_type))
                self.assertIs(classify_entry(entry).kind, UNSUPPORTED_TYPE)
        for bad in ("", None, 5):
            with self.subTest(entry_type=bad):
                with self.assertRaises(EntryError):
                    parse_entry(_w_element(entryType=bad))

    def test_section_0_5_step_3_in_one_place(self):
        """§0.5 step 3, as written: a type this build does not implement is an
        unsupported type when the format REGISTERS it, or when the format is
        open; malformed only when it is unregistered at a closed format. No
        closed format registers a type it does not implement today, so the
        registered half is asked of the rule directly."""
        from verifier.chain import _unimplemented_type_is_capability as capability
        for version in OPEN_ENTRY_FORMATS:
            for name in ("daily_root", "draw_open", "example_future_type"):
                with self.subTest(version=version, entry_type=name):
                    self.assertTrue(capability(version, name))
        for version in CLOSED_ENTRY_FORMATS:
            with self.subTest(version=version):
                self.assertTrue(capability(version, "daily_root"))
                self.assertTrue(capability(version, "correction"))
                self.assertFalse(capability(version, "card_issuance"))
                self.assertFalse(capability(version, "example_future_type"))

    def test_format_4_stays_open(self):
        """§13.12's V09a: an unregistered type at format 4 is still capability —
        the verdict 1.18 would have moved had it closed format 4."""
        report = verify_artifacts(load_from_directory(
            os.path.join(ROOT, "fixtures", "spec-1.7", "v09a-unregistered-type-open-format")))
        self.assertIs(report.verdict(), Verdict.INCOMPLETE)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])

    def test_format_7_is_a_format_this_build_does_not_define(self):
        # Format 6 until SPEC 1.23 defined it (§6.2p). A format-5 issuance
        # relabelled 6 is now read at format 6, which requires supplyTag on every
        # entry: malformed (§13.28's X29a), never a capability finding.
        entry = parse_entry(_w_element(formatVersion=7))
        self.assertIs(classify_entry(entry).kind, UNSUPPORTED_FORMAT)
        with self.assertRaises(EntryError):
            parse_entry(_w_element(formatVersion=6))



# ---------------------------------------------------------------------------
# §6.2m: a leafNonce served on the public format-5 entry is MALFORMED
# (found by an independent review)
# ---------------------------------------------------------------------------


def _with_member(vid: str, seq: int, **members: Any) -> List[Dict[str, Any]]:
    """``vid``'s run, as received, with ``members`` added to the element at ``seq``
    and nothing else changed — no hash recomputed, no other member touched."""
    elements = [dict(e) for e in _elements(vid)]
    (target,) = [e for e in elements if e["seq"] == seq]
    target.update(members)
    return elements


def _cli(elements: List[Dict[str, Any]]) -> int:
    """The CLI's exit code for a single-document run of ``elements``, written to
    a fresh directory and read by ``main`` exactly as ``--dir`` reads one."""
    import tempfile
    from verifier.__main__ import main
    with tempfile.TemporaryDirectory() as directory:
        with open(os.path.join(directory, "entries.json"), "w", encoding="utf-8") as handle:
            json.dump({"entriesFormatVersion": 1, "count": len(elements), "entries": elements},
                      handle)
        with contextlib.redirect_stdout(io.StringIO()):
            return main(["--dir", directory])


class TestALeafNonceOnThePublicEntryIsMalformed(unittest.TestCase):
    """§6.2m: a member named ``leafNonce`` on a format-5 ``card_issuance`` in
    §9.1's run is malformed (§0.5 step 4, integrity) — whatever its value — and
    the run is never VERIFIED. Publishing the nonce there restores the attack's
    test against the root, so it is the one member §6.1's open rule does not
    cover; every other member a format does not define is still not read."""

    #: (vector, seq, the real nonce): W's on N01, with its leaf set and proof;
    #: P1's on N02, the pre-certification walk the attack reads.
    CASES = (("N01", 2, "W"), ("N02", 5, "P1"))

    def _assert_refused(self, elements: List[Dict[str, Any]], seq: int) -> None:
        entries, refusals, notes = parse_entries(
            {"entriesFormatVersion": 1, "count": len(elements), "entries": elements}
        )
        (refusal,) = refusals
        self.assertIn("leafNonce", refusal)
        self.assertIn("§6.2m forbids", refusal)
        (entry,) = [e for e in entries if e.seq == seq]
        self.assertIs(classify_entry(entry).kind, MALFORMED)
        self.assertEqual(len(entries), len(elements))  # kept in its place (§6.4)
        self.assertFalse([n for n in notes if "leafNonce" in n])
        report = _report_for(elements)
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertNotEqual(report.exit_code(), 0)
        integrity = _texts(report, Kind.INTEGRITY)
        self.assertTrue(
            any("seq %d" % seq in t and "malformed" in t and "leafNonce" in t for t in integrity),
            integrity,
        )
        # Never downgraded to a note beside a pass.
        self.assertFalse([t for t in _texts(report, Kind.NOTE) if "leafNonce" in t
                          and ("PUBLISHER OBLIGATION" in t or "§6.2m forbids" in t)])
        self.assertEqual(_cli(elements), 1)

    def test_A_the_real_nonce_leaked(self):
        """The exact nonce the leaf ends with — every hash, link and binding
        otherwise reproduces — and the run is FAILED."""
        for vid, seq, name in self.CASES:
            with self.subTest(vector=vid):
                self._assert_refused(
                    _with_member(vid, seq, leafNonce=DISCLOSED[name]["leafNonce"]), seq)

    def test_B_a_wrong_nonce_leaked(self):
        """Well-formed 32 bytes that are not the leaf's: the same refusal. The
        rule is about publishing the field, not about its value."""
        for vid, seq, name in self.CASES:
            real = DISCLOSED[name]["leafNonce"]
            wrong = real[:-1] + ("0" if real[-1] != "0" else "1")
            for nonce in (wrong, "ab" * 32, "00" * 32):
                with self.subTest(vector=vid, nonce=nonce):
                    self._assert_refused(_with_member(vid, seq, leafNonce=nonce), seq)

    def test_C_a_malformed_nonce_leaked(self):
        """Not 32 bytes, not bare hex, not a string, null: the same refusal —
        the value is never read, so its shape cannot make it acceptable."""
        for bad in ("zz", "ab" * 31, "ab" * 33, "AB" * 32, "0x" + "ab" * 32,
                    "sha256:" + "ab" * 32, "", None, 0, True, ["ab" * 32], {"hex": "ab" * 32}):
            for vid, seq, _name in self.CASES:
                with self.subTest(vector=vid, nonce=bad):
                    self._assert_refused(_with_member(vid, seq, leafNonce=bad), seq)

    def test_D_the_honest_entry_is_unchanged(self):
        """No such member: N01 and N02 read exactly as before — VERIFIED, every
        hash reproduced, no refusal, no leafNonce note."""
        for vid, _seq, _name in self.CASES:
            with self.subTest(vector=vid):
                elements = _elements(vid)
                entries, refusals, notes = parse_entries(
                    {"entriesFormatVersion": 1, "count": len(elements), "entries": elements}
                )
                self.assertEqual(refusals, [])
                self.assertFalse([n for n in notes if "leafNonce" in n])
                for entry in entries:
                    self.assertIs(classify_entry(entry).kind, SUPPORTED)
                    self.assertEqual(entry_hash(entry), entry.entry_hash)
                report = _report_for(elements)
                self.assertIs(report.verdict(), Verdict.VERIFIED)
                self.assertEqual(report.exit_code(), 0)
                self.assertEqual(_cli(elements), 0)
                self.assertIs(_run(vid).verdict(), Verdict.VERIFIED)

    def test_E_a_harmless_unknown_member_is_still_not_read(self):
        """§6.1's open rule is untouched: a member no format defines, on the same
        format-5 issuance, is not read, not compared and not grounds for
        refusal — so this is not a "reject every extra field" rule. Nor is a
        near-miss name: JSON member names are exact, and no alias is invented."""
        for member in ({"x-publisherNote": "rendered by build 42"}, {"extension": {"a": 1}},
                       {"leafnonce": "ab" * 32}, {"LeafNonce": "ab" * 32},
                       {"nonce": "ab" * 32}):
            for vid, seq, _name in self.CASES:
                with self.subTest(vector=vid, member=member):
                    elements = _with_member(vid, seq, **member)
                    _e, refusals, _n = parse_entries(
                        {"entriesFormatVersion": 1, "count": len(elements), "entries": elements}
                    )
                    self.assertEqual(refusals, [])
                    report = _report_for(elements)
                    self.assertIs(report.verdict(), Verdict.VERIFIED)
                    self.assertEqual(_cli(elements), 0)

    def test_only_a_nonce_bearing_issuance_is_asked(self):
        """Where the entry's leaf has no nonce, or this build cannot read the
        entry, a member of that name is not a nonce it can name: on a format-4
        issuance it is §6.1's unread member; on an unsupported format or type the
        run is not refused for it (§0.4)."""
        for over in ({"formatVersion": 4}, {"formatVersion": 6}, {"entryType": "draw_open"}):
            with self.subTest(over=over):
                odd = [dict(e) for e in _elements("N01")]
                odd[1].update(over)
                odd[1]["leafNonce"] = "ab" * 32
                _e, refusals, said = parse_entries(
                    {"entriesFormatVersion": 1, "count": 2, "entries": odd})
                self.assertFalse([r for r in refusals if "leafNonce" in r])
                self.assertFalse([n for n in said if "leafNonce" in n])

    def test_the_proof_s_entry_is_not_the_run(self):
        """§6.2m's rule is the run's: §8's proof is served only once disclosure
        opens and carries the nonce in its own leaf, so a member of that name on
        its ``entry`` is read as §6.1 reads any member it does not define."""
        self.assertIs(classify_entry(parse_entry(_w_element(leafNonce="ab" * 32))).kind,
                      SUPPORTED)

    def test_n11_is_the_vector(self):
        """§13.23's N11: N02's walk with P1's real nonce on entry 5 — FAILED,
        and the attack recovers P1 from that walk at once."""
        self.assertIs(_run("N11").verdict(), Verdict.FAILED)
        self.assertEqual(
            [e for e in _elements("N11") if e["seq"] != 5],
            [e for e in _elements("N02") if e["seq"] != 5],
        )
        (leaked,) = [e for e in _elements("N11") if e["seq"] == 5]
        self.assertEqual(leaked, dict(next(e for e in _elements("N02") if e["seq"] == 5),
                                      leafNonce=DISCLOSED["P1"]["leafNonce"]))


def _report_for(elements: List[Dict[str, Any]], **documents: bytes):
    artifacts = ArtifactSet(description="test")
    artifacts.entries = LoadedDocument(
        origin="entries.json", raw=b"",
        parsed={"entriesFormatVersion": 1, "count": len(elements), "entries": elements},
    )
    return verify_artifacts(artifacts)


# ---------------------------------------------------------------------------
# The attack, with this package's own encoder and hash
# ---------------------------------------------------------------------------

Encoder = Callable[[Leaf, int], bytes]


def _public_nonce_guesses(element: Dict[str, Any], commitment: str, verification_id: str,
                          edition_id: str, serial_no: int) -> List[str]:
    """Every nonce a reader could derive from what is public, or the holder from
    what they hold — and whatever the entry itself serves as one."""
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    salt = bytes.fromhex(element["salt"])
    guesses = [
        "00" * 32,
        sha(salt),
        sha(commitment.encode("ascii")),
        commitment,
        sha(bytes.fromhex(commitment)),
        sha(verification_id.encode("ascii")),
        sha(_lp(edition_id.encode("ascii")) + _u64(serial_no)),
        sha(_u64(element["publishedAt"])),
        element["merkleRoot"],
        element["entryHash"],
        sha(bytes.fromhex(element["entryHash"])),
    ]
    if len(salt) == 32:
        guesses.append(salt.hex())
    if element.get("prevEntryHash"):
        guesses.append(element["prevEntryHash"])
        guesses.append(sha(bytes.fromhex(element["prevEntryHash"])))
    served = element.get("leafNonce")
    if isinstance(served, str):
        guesses.append(served)
    return guesses


def attack(elements: Sequence[Dict[str, Any]], verification_id: str,
           universe: Sequence[Dict[str, Any]] = UNIVERSE, window_ms: int = WINDOW_MS,
           known_nonces: Iterable[str] = (), encoder: Encoder = encode_leaf
           ) -> Dict[int, List[Tuple[str, int, int]]]:
    """The attack's search, run against a public run of entries.

    For every supported ``card_issuance`` it computes §4's commitment for each
    candidate ``(editionId, serialNo)`` under the entry's PUBLISHED salt,
    encodes the candidate leaf with ``encoder`` — this package's own, unless a
    test hands it a mutant — at the leaf format §0.3 gives the entry, and hashes
    it with §5.1's ``leafHash``. At a leaf format that ends with a nonce it tries
    every nonce a reader could derive, the nonce the entry serves if it serves
    one, and ``known_nonces``. Returns ``{seq: [(editionId, serialNo,
    issuedAt), ...]}`` for every entry whose root a candidate reproduced."""
    known = list(known_nonces)
    found: Dict[int, List[Tuple[str, int, int]]] = {}
    for element in elements:
        entry = parse_entry(element)
        if classify_entry(entry).kind != SUPPORTED or entry.entry_type != "card_issuance":
            continue
        leaf_format = leaf_format_for(entry.format_version, entry.entry_type)
        salt = bytes.fromhex(entry.salt_hex)
        base_instant = entry.published_at - window_ms
        for edition in universe:
            low, high = edition["serials"]
            for serial in range(low, high + 1):
                commitment = holder_commitment(
                    entry.format_version, verification_id, salt, edition["editionId"], serial,
                    entry_type=entry.entry_type,
                )
                if leaf_format in NONCE_LEAF_FORMATS:
                    nonces: List[Optional[str]] = _public_nonce_guesses(
                        element, commitment, verification_id, edition["editionId"], serial
                    ) + known
                else:
                    nonces = [None]
                for nonce in nonces:
                    leaf = Leaf(edition["editionId"], serial, base_instant,
                                edition["artworkContentHash"], edition["metadataContentHash"],
                                commitment, leaf_nonce=nonce)
                    encoded = encoder(leaf, leaf_format)
                    # Encoded once per candidate and then varied in its u64(issuedAt)
                    # only: the encoding is positional, so this IS encoder() at each
                    # instant — asserted here once per candidate, not assumed.
                    marker = _u64(base_instant)
                    assert encoded.count(marker) == 1
                    at = encoded.index(marker)
                    later = dataclasses.replace(leaf, issued_at=base_instant + 1)
                    assert encoder(later, leaf_format) == (
                        encoded[:at] + _u64(base_instant + 1) + encoded[at + 8:]
                    )
                    for instant in range(base_instant, entry.published_at + 1):
                        candidate = encoded[:at] + _u64(instant) + encoded[at + 8:]
                        if leaf_hash(candidate).hex() == entry.merkle_root:
                            found.setdefault(entry.seq, []).append(
                                (edition["editionId"], serial, instant)
                            )
    return found


def issue_pack(cards: Sequence[Tuple[Dict[str, Any], int]], verification_id: str,
               entry_format: int, previous: Dict[str, Any], issued_at: int,
               nonce_of: Optional[Callable[..., str]] = None, encoder: Encoder = encode_leaf,
               serve_nonce: bool = False) -> Tuple[List[Dict[str, Any]], List[Leaf]]:
    """What a publisher writes for one pack: one ``card_issuance`` per card, in
    one transaction — one ``issuedAt`` — each with a fresh salt and, at entry
    format 5, a fresh nonce from ``nonce_of`` (random unless a test says
    otherwise). Returns the elements as §9.1 serves them, and the leaves."""
    nonce_of = nonce_of or (lambda **_: secrets.token_bytes(32).hex())
    elements: List[Dict[str, Any]] = []
    leaves: List[Leaf] = []
    prev = previous
    leaf_format = leaf_format_for(entry_format, "card_issuance")
    for index, (edition, serial) in enumerate(cards):
        salt = secrets.token_bytes(32)
        commitment = holder_commitment(entry_format, verification_id, salt, edition["editionId"],
                                       serial, entry_type="card_issuance")
        nonce = (nonce_of(salt=salt, commitment=commitment, edition=edition, serial=serial,
                          previous=prev) if leaf_format in NONCE_LEAF_FORMATS else None)
        leaf = Leaf(edition["editionId"], serial, issued_at, edition["artworkContentHash"],
                    edition["metadataContentHash"], commitment, leaf_nonce=nonce)
        element = {
            "seq": prev["seq"] + 1,
            "entryHash": "00" * 32,
            "prevEntryHash": prev["entryHash"],
            "merkleRoot": leaf_hash(encoder(leaf, leaf_format)).hex(),
            "leafCount": 1,
            "salt": salt.hex(),
            "publishedAt": issued_at + 1 + index,
            "formatVersion": entry_format,
            "entryType": "card_issuance",
            "correctsSeq": 0,
            "correctionReason": "",
            "tierStats": [],
            "drawOpenSeq": 0,
        }
        element["entryHash"] = entry_hash(parse_entry(element))
        if serve_nonce:
            element["leafNonce"] = nonce
        elements.append(element)
        leaves.append(leaf)
        prev = element
    return elements, leaves


def _drop_the_nonce(leaf: Leaf, leaf_format: int) -> bytes:
    """A mutant of §3.2: leaf format 4 with its nonce taken out — the version
    word kept, the six fields, nothing after them."""
    if leaf_format not in NONCE_LEAF_FORMATS:
        return encode_leaf(leaf, leaf_format)
    return struct.pack(">I", leaf_format) + encode_leaf(
        dataclasses.replace(leaf, leaf_nonce=None), 3)[4:]


PACK = [
    (UNIVERSE[1], 20),
    (UNIVERSE[2], 33),
    (UNIVERSE[0], 2),
    (UNIVERSE[1], 63),
]
GENESIS = _elements("N02")[0]
PACK_HOLDER = "0199e0f1-0213-7c40-9d51-9e0fa1b2c3d4"
PACK_INSTANT = 1793664000400


class TestIssue588TheAttack(unittest.TestCase):
    def test_the_positive_control_a_format_4_card_is_recovered(self):
        """The attack in one line: §13.10's holder, from N02's public walk alone,
        recovers §13.10's card from the format-4 entry at seq 2."""
        found = attack(_elements("N02"), HOLDERS["format4"]["verificationId"])
        self.assertEqual(sorted(found), [2])
        self.assertEqual(found[2], [(UNIVERSE[0]["editionId"], 7, 1792022400121)])

    def test_n02_before_certification_no_format_5_card_is_recovered(self):
        for holder in ("Q", "P"):
            with self.subTest(holder=holder):
                found = attack(_elements("N02"), HOLDERS[holder]["verificationId"])
                self.assertEqual({seq: hits for seq, hits in found.items() if seq >= 3}, {})

    def test_n09_never_certified_with_another_card_s_nonce_public(self):
        """Pack Q's holder, from everything N09 publishes — P1's nonce among it,
        tried against every entry — recovers neither of Q's cards."""
        found = attack(_elements("N09"), HOLDERS["Q"]["verificationId"],
                       known_nonces=[DISCLOSED["P1"]["leafNonce"]])
        self.assertEqual({seq: hits for seq, hits in found.items() if seq >= 3}, {})

    def test_a_wrong_holder_recovers_nothing_even_at_format_4(self):
        found = attack(_elements("N02"), "0199ffff-ffff-7fff-8fff-ffffffffffff")
        self.assertEqual(found, {})

    def test_after_certification_the_holder_verifies_their_card(self):
        """N10: P1's leaf set and proof published. The holder recomputes their
        commitment from their own id and the entry's salt, the leaf — nonce
        included — reproduces the root N02 published, and the verifier's own run
        binds the leaf set and verifies the proof. With the disclosed nonce the
        same search finds exactly that card."""
        leaf = DISCLOSED["P1"]
        (p1,) = [e for e in _elements("N10") if e["seq"] == 5]
        self.assertEqual(p1, next(e for e in _elements("N02") if e["seq"] == 5))
        self.assertEqual(
            holder_commitment(5, HOLDERS["P"]["verificationId"], bytes.fromhex(p1["salt"]),
                              leaf["editionId"], leaf["serialNo"], entry_type="card_issuance"),
            leaf["holderCommitment"],
        )
        parsed, _ = parse_leaf({k: v for k, v in leaf.items() if k not in ("leafFormat", "leafHash")},
                               leaf_format=4)
        self.assertEqual(leaf_hash(encode_leaf(parsed, 4)).hex(), p1["merkleRoot"])
        report = _run("N10")
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        self.assertIs(report.conformance["C3"].status, Status.CHECKED)
        self.assertIs(report.conformance["C4"].status, Status.CHECKED)
        found = attack(_elements("N10"), HOLDERS["P"]["verificationId"],
                       known_nonces=[leaf["leafNonce"]])
        self.assertEqual(found.get(5), [(leaf["editionId"], leaf["serialNo"], leaf["issuedAt"])])

    def test_a_pack_this_test_issues_at_format_4_is_recovered_whole(self):
        elements, _ = issue_pack(PACK, PACK_HOLDER, 4, GENESIS, PACK_INSTANT)
        found = attack(elements, PACK_HOLDER)
        self.assertEqual(
            sorted((hits[0][0], hits[0][1]) for hits in found.values()),
            sorted((e["editionId"], s) for e, s in PACK),
        )

    def test_the_same_pack_at_format_5_is_not(self):
        elements, leaves = issue_pack(PACK, PACK_HOLDER, 5, GENESIS, PACK_INSTANT)
        self.assertEqual(attack(elements, PACK_HOLDER), {})
        # ...and is the moment its nonces are published: the search was able to.
        found = attack(elements, PACK_HOLDER, known_nonces=[leaf.leaf_nonce for leaf in leaves])
        self.assertEqual(len(found), len(PACK))

    def test_mutant_the_nonce_dropped_from_the_leaf_reopens_the_attack(self):
        """THE load-bearing control. The same format-5 pack, written and searched
        with leaf format 4 minus its nonce: every card is recovered again. So the
        nonce — not the format number, not the gate, not anything else — is what
        closes the attack."""
        elements, _ = issue_pack(PACK, PACK_HOLDER, 5, GENESIS, PACK_INSTANT,
                                 encoder=_drop_the_nonce)
        found = attack(elements, PACK_HOLDER, encoder=_drop_the_nonce)
        self.assertEqual(len(found), len(PACK))

    def test_mutant_a_nonce_derived_from_public_values_reopens_the_attack(self):
        derivations = {
            "the salt": lambda salt, **_: salt.hex(),
            "SHA-256 of the salt": lambda salt, **_: hashlib.sha256(salt).hexdigest(),
            "zero": lambda **_: "00" * 32,
            "the holder's commitment": lambda commitment, **_: commitment,
            "the previous entry's hash": lambda previous, **_: previous["entryHash"],
        }
        for name, derive in derivations.items():
            with self.subTest(nonce=name):
                elements, _ = issue_pack(PACK, PACK_HOLDER, 5, GENESIS, PACK_INSTANT,
                                         nonce_of=derive)
                self.assertEqual(len(attack(elements, PACK_HOLDER)), len(PACK))

    def test_mutant_a_nonce_served_on_the_entry_reopens_the_attack_and_is_malformed(self):
        """The invariant: a verifier cannot stop a publisher revealing the nonce,
        and it never certifies that it did. Every card of the pack is recovered
        from the walk, and every one of those entries is malformed — FAILED."""
        elements, _ = issue_pack(PACK, PACK_HOLDER, 5, GENESIS, PACK_INSTANT, serve_nonce=True)
        self.assertEqual(len(attack(elements, PACK_HOLDER)), len(PACK))
        report = _report_for([GENESIS] + elements)
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertNotEqual(report.exit_code(), 0)
        refused = [t for t in _texts(report, Kind.INTEGRITY)
                   if "malformed" in t and "leafNonce" in t]
        self.assertEqual(len(refused), len(PACK))
        self.assertFalse([t for t in _texts(report, Kind.NOTE) if "leafNonce" in t])

    def test_n11_the_leak_recovers_p1_and_the_run_is_failed(self):
        """§13.23's N11, the attack control on the vectors: pack P's holder, from
        N02's walk with P1's nonce on entry 5 and nothing else, recovers P1 —
        the card N02 alone does not give up — and the verifier reads that walk
        FAILED, entry 5 malformed."""
        self.assertEqual(
            {s: h for s, h in attack(_elements("N02"), HOLDERS["P"]["verificationId"]).items()
             if s >= 3}, {})
        found = attack(_elements("N11"), HOLDERS["P"]["verificationId"])
        leaf = DISCLOSED["P1"]
        self.assertEqual(found.get(5), [(leaf["editionId"], leaf["serialNo"], leaf["issuedAt"])])
        report = _run("N11")
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertEqual(report.exit_code(), 1)
        self.assertTrue(any("seq 5" in t and "malformed" in t and "leafNonce" in t
                            for t in _texts(report, Kind.INTEGRITY)))

    def test_the_honest_pack_verifies_and_shows_no_card(self):
        elements, _ = issue_pack(PACK, PACK_HOLDER, 5, GENESIS, PACK_INSTANT)
        report = _report_for([GENESIS] + elements)
        self.assertIs(report.verdict(), Verdict.VERIFIED)
        self.assertEqual(report.counters["entry hashes reproduced"], 1 + len(PACK))
        self.assertFalse([t for t in _texts(report, Kind.NOTE) if "leafNonce" in t])


# ---------------------------------------------------------------------------
# Over HTTPS: a leaf set not yet disclosed answers 404, and that is availability
# ---------------------------------------------------------------------------

ORIGIN = "https://scorch.test"


class GatedOrigin:
    """An origin serving N02's chain as the publisher serves it: the walk at
    version 2; a leaf set only for an issuance whose disclosure is open, and
    ``404`` for the others; and empty anchor bundles."""

    def __init__(self, test: unittest.TestCase, elements, disclosed: Dict[int, bytes]):
        self.elements = elements
        self.disclosed = disclosed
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
                element = self.elements[seq - 1]
                bundle = {"bundleFormatVersion": 1, "anchors": [],
                          "entry": {"seq": seq, "entryHash": element["entryHash"]}}
                return scj_bytes(bundle), {}
            if seq == 1:
                # The genesis daily_root's leaf set: zero leaves, served as ever.
                element = self.elements[0]
                body = scj_bytes({
                    "entryHash": element["entryHash"], "leafCount": 0, "leafFormatVersion": 3,
                    "leafSetFormatVersion": 1, "leaves": [], "merkleRoot": element["merkleRoot"],
                    "publishedAt": element["publishedAt"], "salt": element["salt"], "seq": 1,
                })
                return body, {"etag": '"%s"' % hashlib.sha256(body).hexdigest()}
            if seq in self.disclosed:
                body = self.disclosed[seq]
                return body, {"etag": '"%s"' % hashlib.sha256(body).hexdigest()}
        raise fetch.classify_status(404, url, b'{"error":"No published leaf set for entry."}')


class TestTheGatedLeafSetIsSealedAndNothingElse(unittest.TestCase):
    """§9.2, §9.5 and §6.2m: a leaf set the publisher does not serve to the
    public is not obtained; the entries are checked whole; nothing becomes
    integrity, and nothing is claimed about the card.

    **SPEC 1.19 restated what the 404 is.** This class was
    ``TestTheGatedLeafSetIsAvailabilityAndNothingElse`` and pinned the run
    INCOMPLETE, one availability finding per withheld issuance. Since 1.19 the
    public API does not owe a stranger a ``card_issuance``'s leaf set at all — a
    pack's is sealed and its holder holds it (§9.2) — so the ``404`` is a note
    naming the sealed evidence, the run is VERIFIED on what was published, and
    the card is still reported unchecked."""

    def _read(self, name: str) -> bytes:
        with open(os.path.join(_dir("N10"), name), "rb") as handle:
            return handle.read()

    def test_before_and_after_pack_p_is_certified(self):
        with open(os.path.join(ROOT, "fixtures", "spec-1.7",
                               "v05-format4-draw-open-seq-present", "leaf-set-2.json"), "rb") as h:
            seq_2 = h.read()
        for disclosed, gated in (({2: seq_2}, {3, 4, 5}),
                                 ({2: seq_2, 5: self._read("leaf-set-5.json")}, {3, 4})):
            with self.subTest(disclosed=sorted(disclosed)):
                origin = GatedOrigin(self, _elements("N02"), disclosed)
                report = verify_artifacts(load_from_https(ORIGIN))
                self.assertIs(report.verdict(), Verdict.VERIFIED)
                self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
                self.assertEqual(report.of_kind(Kind.CAPABILITY), [])
                self.assertEqual(report.of_kind(Kind.AVAILABILITY), [])
                sealed = sorted(
                    int(re.search(r"leaf-sets/(\d+)", f.where).group(1))
                    for f in report.of_kind(Kind.NOTE)
                    if "leaf-sets/" in f.where and "SEALED ISSUANCE EVIDENCE" in f.message
                )
                self.assertEqual(sealed, sorted(gated))
                for f in report.of_kind(Kind.NOTE):
                    if "SEALED ISSUANCE EVIDENCE" in f.message:
                        self.assertIn("NOT checked", f.message)
                self.assertIs(report.conformance["C1"].status, Status.CHECKED)
                self.assertIs(report.conformance["C2"].status, Status.CHECKED)
                self.assertIs(report.conformance["C3"].status, Status.CHECKED)
                self.assertEqual(report.counters["entry hashes reproduced"], 5)
                for seq in (2, 3, 4, 5):
                    self.assertIn("/api/transparency/leaf-sets/%d" % seq, origin.requested)


# ---------------------------------------------------------------------------
# SPEC 1.17's verifier, recorded; and what this repository ships
# ---------------------------------------------------------------------------


class TestTheRecordedWitness(unittest.TestCase):
    def test_1_17_never_reads_an_honest_format_5_vector_as_failed(self):
        """Recorded, not re-run (``MANIFEST.json``'s ``spec117Witness``): the
        verifier, unchanged, read every honest vector
        INCOMPLETE — capability, never integrity — and FAILED only where an
        element it can read was changed."""
        self.assertIn("It is a measurement, recorded once", MANIFEST["spec117Witness"])
        failed = []
        for vector in MANIFEST["vectors"]:
            witness = vector["spec117Witness"]
            with self.subTest(vector=vector["id"]):
                if vector["expect"]["verdict"] == "VERIFIED":
                    self.assertEqual(witness["verdict"], "INCOMPLETE")
                    self.assertEqual(witness["integrity"], 0)
                    self.assertGreater(witness["capability"], 0)
                self.assertNotEqual(witness["verdict"], "VERIFIED")
            if witness["verdict"] == "FAILED":
                failed.append(vector["id"])
        self.assertEqual(failed, ["N04c", "N06a", "N07b"])

    def test_the_spec_records_the_same_column(self):
        spec = _section("### 13.23", "**What these catch.**")
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                (row,) = [l for l in spec.splitlines() if l.startswith("| **%s** |" % vector["id"])]
                cells = [c.strip() for c in row.strip("|").split("|")]
                self.assertEqual(cells[-2], vector["expect"]["verdict"])
                self.assertEqual(cells[-1], vector["spec117Witness"]["verdict"])


class TestWhatIsShipped(unittest.TestCase):
    PLACEHOLDER = (
        # §13.21's K27 — a page declaring an undefined entriesFormatVersion 3 — is
        # 1.16's row and stays: version 3 is still undefined, so it is capability.
        "WITHHELD", "withheld element", "withheld representation", "\"withheld\"",
        "withheld: true", "entriesFormatVersion 3", "check_reveal",
        "revealed_by_leaf_set", "verdictCaveats", "limit 15 says",
    )

    def _shipped(self):
        for name in ("SPEC.md", "README.md", "USAGE.md", "IMPLEMENTATION.md"):
            yield name
        for directory in ("verifier",):
            for name in sorted(os.listdir(os.path.join(ROOT, directory))):
                if name.endswith(".py"):
                    yield os.path.join(directory, name)
        for root, _dirs, files in os.walk(VECTORS):
            for name in files:
                yield os.path.relpath(os.path.join(root, name), ROOT)

    def test_no_placeholder_vocabulary_of_the_replaced_draft(self):
        offenders = []
        for name in self._shipped():
            with open(os.path.join(ROOT, name), "rb") as handle:
                text = handle.read().decode("utf-8")
            for word in self.PLACEHOLDER:
                if word in text:
                    offenders.append("%s: %r" % (name, word))
        self.assertEqual(offenders, [])

    def test_the_spec_says_what_the_build_does(self):
        spec = _spec()
        # 1.19 (the privacy-cohorted listing) moved the version and put its box
        # first; 1.18's stays, second — third since 1.20 put its own first, and
        # fourth since 1.21 (the Unicode form of hashed text) did.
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
        self.assertRegex(spec, r"(?m)^\| 1\.18 \| ")
        self.assertIn("### 6.2m The issuance's leaf nonce (entry format 5) (1.18)", spec)
        self.assertIn("| 5 | `card_issuance` | **4**", spec)
        self.assertIn(" || lp(bytes32(leafNonce))", spec)
        self.assertIn("**At format 5 the preimage is format 4's, byte for byte, but for `u32(5)`",
                      spec)
        fifteen = " ".join(next(t for t in LIMITS if t.startswith("15.")).split())
        self.assertIn("SHOWS ITS CARD ONLY ONCE ITS LEAF IS PUBLISHED", fifteen)
        self.assertIn("never reports that card as checked", fifteen)
        self.assertIn("15. **A format-5 `card_issuance` shows its card only once its leaf is "
                      "published", spec)

    def test_the_spec_and_limit_15_say_a_served_nonce_is_malformed(self):
        """§6.2m, §6.1, §0.5 step 4, and limit 15 say the build's rule — malformed, integrity — and none still says it is
        a publisher obligation note."""
        spec = " ".join(_spec().split())
        for said in (
            "**`leafNonce` MUST NOT appear on a format-5 `card_issuance` in §9.1's run**",
            "**The prohibition is security-critical**",
            "MUST refuse the element as **malformed** (§0.5 step 4; integrity)",
            "§6.2m forbids it, and a verifier MUST refuse that element as malformed",
            "§6.2m's prohibition of `leafNonce` on a format-5 `card_issuance`",
            
            "a nonce served on the entry itself — is malformed, integrity (§6.2m)",
        ):
            with self.subTest(said=said):
                self.assertIn(said, spec)
        for stale in ("MUST report it as a **publisher obligation** note",
                      "is the one case a verifier notes",
                      "notes only a nonce served on the entry itself",
                      "as a publisher obligation, never integrity"):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, spec)
        fifteen = " ".join(next(t for t in LIMITS if t.startswith("15.")).split())
        self.assertIn("a nonce served on the entry itself — is reported as a malformed entry, "
                      "an integrity failure", fifteen)
        self.assertNotIn("notes only", fifteen)

    def test_the_stale_draw_open_seq_sentences_are_gone(self):
        spec = _spec()
        for stale in ("which the publisher does not yet emit",
                      "because the publisher omits `drawOpenSeq`",
                      "**Today it does not**"):
            with self.subTest(stale=stale):
                self.assertNotIn(stale, spec)
        self.assertIn("**It does, read from the publisher's source for 1.18**",
                      spec)
        from verifier.report import NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER as ceiling
        self.assertNotIn("published without drawOpenSeq", ceiling)
        self.assertNotIn("serves the single document", ceiling)


if __name__ == "__main__":
    unittest.main()
