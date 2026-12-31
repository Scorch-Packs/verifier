# -*- coding: utf-8 -*-
"""SPEC 1.24 — a draw's ranking (§6.2v, §10.5, C18) and entrant inclusion (§6.2w, C19).

1. **Every vector of ``fixtures/spec-1.24/`` against its expectation.** Each
   directory is run with the queries its manifest lists, and what the report
   says is held to ``expect``: the verdict, the classes of finding, every
   ranking's outcome and — where one is recomputed — its seed and its whole
   order, every rank statement's outcome, every inclusion query's. A key the
   manifest omits is NOT SPECIFIED by that vector. The values were built by
   ``generate.py`` from the prose alone, and the outcomes written from the
   prose; ``baseline`` and ``publisherWitness`` are recorded there and not
   asserted here.

2. **The construction, one rule at a time, from the prose**: the seed rebuilt by
   hand from the manifest's segments, the stream's first block, ``uniform`` at
   its boundaries and the positions from scripted words — the rows no hashed
   vector can reach — and the prefix property.

3. **Each high-consequence rule, mutated, is caught by a named vector.**

4. **What must never happen**: a code key printed, a mistyped reference
   echoed, a reason given for an absence, a rank called a win, a close
   consulted, a request changed by a query, a forged beacon unsettling an honest
   log's round in force — and a run with nothing supplied reading as anything
   but what SPEC 1.23 read.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from typing import Any, Dict, List
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import verifier  # noqa: E402
from verifier import draw_ranking as rankings  # noqa: E402
from verifier import entrant_inclusion as inclusion  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import (  # noqa: E402
    CONFORMANCE_ITEMS,
    LIMITS,
    NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER,
    SPEC_VERSION,
    Kind,
    Report,
    Status,
    Verdict,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.24")
SPEC = os.path.join(ROOT, "SPEC.md")

with open(os.path.join(VECTORS, "MANIFEST.json"), "rb") as _handle:
    MANIFEST = json.loads(_handle.read().decode("utf-8"))
BY_ID = {v["id"]: v for v in MANIFEST["vectors"]}
RV = MANIFEST["rankingVectors"]
BEACONS = {b["round"]: b for b in MANIFEST["beacons"]["rounds"]}

STATUS = {"CHECKED": Status.CHECKED, "FAILED": Status.FAILED, "NOT_EXERCISED": Status.NOT_EXERCISED}


def _spec() -> str:
    with open(SPEC, "rb") as handle:
        return handle.read().decode("utf-8")


def section(heading: str, end: str) -> str:
    return _spec().split(heading, 1)[1].split(end, 1)[0]


def _dir(vector_id: str) -> str:
    return os.path.join(VECTORS, BY_ID[vector_id]["dir"])


def _queries(vector: Dict[str, Any]) -> Dict[str, Any]:
    q = vector["queries"]
    return {
        "rank_statements": [(s["drawOpenSeq"], s["rank"], s["reference"])
                            for s in q.get("rankStatements", [])],
        "inclusion_queries": [(s["drawOpenSeq"], s["reference"]) for s in q.get("inclusion", [])],
    }


def run(vector_id: str, directory: str = None, **kwargs) -> Report:
    vector = BY_ID[vector_id]
    arguments = _queries(vector)
    arguments.update(kwargs)
    return verify_artifacts(load_from_directory(directory or _dir(vector_id)), **arguments)


def disagreements(vector_id: str, report: Report) -> List[tuple]:
    """Every place ``report`` departs from the vector's ``expect``. Empty when it agrees."""
    expect = BY_ID[vector_id]["expect"]
    payload = report.to_json()
    draws = payload.get("draws") or {}
    found: List[tuple] = []
    if payload["verdict"] != expect["referenceVerdict"]:
        found.append(("verdict", payload["verdict"], expect["referenceVerdict"]))
    kinds = {f["kind"] for f in payload["findings"]}
    for kind in ("integrity", "capability", "availability"):
        if (kind in kinds) is not expect[kind]:
            found.append((kind, kind in kinds, expect[kind]))
    for name, code in (("c18", "C18"), ("c19", "C19")):
        if name in expect and report.conformance[code].status is not STATUS[expect[name]]:
            found.append((name, report.conformance[code].status.value, expect[name]))
    for block in ("rankings", "rankStatements", "inclusion"):
        if block not in expect:
            continue
        got = draws.get(block, [])
        if len(got) != len(expect[block]):
            found.append((block, len(got), len(expect[block])))
            continue
        for row, want in zip(got, expect[block]):
            for key, value in want.items():
                if key == "reference":
                    continue  # the operator's own string: never in a report
                if key == "why" and value == "beaconRefused":
                    if row.get("why") not in ("beaconMalformed", "beaconDoesNotVerify"):
                        found.append((block, key, row.get("why"), value))
                elif row.get(key) != value:
                    found.append((block, key, row.get(key), value))
    if "beaconsNotUsed" in expect and draws.get("beaconsNotUsed") != expect["beaconsNotUsed"]:
        found.append(("beaconsNotUsed", draws.get("beaconsNotUsed"), expect["beaconsNotUsed"]))
    if "inclusionDistinctEntries" in expect:
        if draws.get("inclusionDistinctEntries") != expect["inclusionDistinctEntries"]:
            found.append(("inclusionDistinctEntries", draws.get("inclusionDistinctEntries")))
    return found


# ---------------------------------------------------------------------------
# 1. Every vector, against its expectation
# ---------------------------------------------------------------------------


class TestEveryVector(unittest.TestCase):
    def test_every_directory_agrees_with_its_expectation(self):
        self.assertEqual(len(MANIFEST["vectors"]), 34)
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                self.assertEqual(disagreements(vector["id"], run(vector["id"])), [])

    def test_the_files_are_the_ones_the_manifest_names(self):
        for vector in MANIFEST["vectors"]:
            directory = os.path.join(VECTORS, vector["dir"])
            self.assertEqual(sorted(os.listdir(directory)), sorted(vector["files"]), vector["id"])
            for name, digest in vector["files"].items():
                with open(os.path.join(directory, name), "rb") as handle:
                    self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), digest, name)

    def test_the_generator_rebuilds_every_file_from_the_prose(self):
        result = subprocess.run(
            [sys.executable, os.path.join(VECTORS, "generate.py"), "--check"],
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("rebuilt from the prose, byte for byte", result.stdout)

    def test_the_generator_imports_neither_this_package_nor_the_engine(self):
        with open(os.path.join(VECTORS, "generate.py"), "rb") as handle:
            source = handle.read().decode("utf-8")
        imports = re.findall(r"^\s*(?:import|from)\s+([A-Za-z_][\w.]*)", source, re.M)
        self.assertEqual(
            sorted(set(imports)),
            ["__future__", "hashlib", "json", "os", "struct", "sys", "typing"],
        )

    def test_every_recomputed_ranking_is_a_permutation_of_its_set(self):
        for vector in MANIFEST["vectors"]:
            for want in vector["expect"].get("rankings", []):
                if want["outcome"] != "RECOMPUTED":
                    continue
                self.assertEqual(len(want["ranks"]), want["entryCount"])
                self.assertEqual(len(set(want["ranks"])), want["entryCount"])

    def test_the_baseline_and_the_witness_are_recorded_for_every_vector_and_not_expected(self):
        self.assertEqual(sorted(MANIFEST["baseline"]["verdicts"]), sorted(BY_ID))
        self.assertIn("nothing in `expect` came from it", MANIFEST["publisherWitness"]["note"])
        # SPEC 1.23's verifier never read a beacon or a query: where the only defect
        # is in material it does not read, it said VERIFIED, and that is its answer.
        for vector_id in ("B01", "B02", "B03", "B09", "H04"):
            self.assertEqual(MANIFEST["baseline"]["verdicts"][vector_id], "VERIFIED")
            self.assertNotEqual(BY_ID[vector_id]["expect"]["referenceVerdict"], "VERIFIED")


# ---------------------------------------------------------------------------
# 2. The construction, from the prose
# ---------------------------------------------------------------------------


def scripted(words):
    queue = list(words)
    taken = []

    def next_word():
        taken.append(queue.pop(0))
        return taken[-1]

    return next_word, taken


class TestTheConstruction(unittest.TestCase):
    def test_the_tags_are_the_bytes_the_prose_counts(self):
        self.assertEqual(rankings.RANKING_TAG, b"scorch:draw-candidate-ranking:drand-quicknet:v1")
        self.assertEqual(len(rankings.RANKING_TAG), 47)
        self.assertEqual(rankings.STREAM_TAG, b"scorch:pack-selection:v1")
        self.assertEqual(len(rankings.STREAM_TAG), 24)
        self.assertEqual(MANIFEST["constructions"]["ranking"]["tagLength"], 47)
        self.assertEqual(MANIFEST["constructions"]["stream"]["blockPreimageLength"], 61)

    def test_r01s_seed_rebuilt_by_hand_from_its_segments(self):
        r01 = RV["A01"]
        preimage = b"".join(bytes.fromhex(segment["hex"]) for segment in r01["seedPreimage"])
        self.assertEqual(len(preimage), 112)
        self.assertEqual([s["length"] for s in r01["seedPreimage"]], [47, 1, 32, 32])
        self.assertEqual(hashlib.sha256(preimage).hexdigest(), r01["seed"])
        self.assertEqual(
            rankings.ranking_seed(r01["entrySetHash"], bytes.fromhex(r01["randomness"])).hex(),
            r01["seed"],
        )

    def test_every_byte_of_the_seed_preimage_matters(self):
        r01 = RV["A01"]
        preimage = b"".join(bytes.fromhex(segment["hex"]) for segment in r01["seedPreimage"])
        for index in range(len(preimage)):
            changed = bytearray(preimage)
            changed[index] ^= 0x01
            self.assertNotEqual(hashlib.sha256(bytes(changed)).hexdigest(), r01["seed"], index)

    def test_the_streams_first_block_and_its_words(self):
        r01 = RV["A01"]
        seed = bytes.fromhex(r01["seed"])
        block0 = hashlib.sha256(b"scorch:pack-selection:v1" + b"\x00" + seed + struct.pack(">I", 0))
        self.assertEqual(block0.hexdigest(), r01["streamBlock0"])
        self.assertEqual(r01["streamBlock0Preimage"],
                         (b"scorch:pack-selection:v1" + b"\x00" + seed + bytes(4)).hex())
        stream = rankings.WordStream(seed)
        words = [stream.next_word() for _ in range(16)]
        self.assertEqual(words[:8], list(struct.unpack(">8I", block0.digest())))
        self.assertEqual(words[8:], list(struct.unpack(">8I", bytes.fromhex(r01["streamBlock1"]))))
        self.assertEqual(words[:4], r01["wordsTaken"])

    def test_r01_ranks_from_the_set_the_digest_and_the_randomness(self):
        r01 = RV["A01"]
        seed, order = rankings.rank_identifiers(
            r01["identifiersInSetOrder"], r01["entrySetHash"], bytes.fromhex(r01["randomness"])
        )
        self.assertEqual(seed.hex(), r01["seed"])
        self.assertEqual(order, r01["ranks"])
        self.assertEqual([r01["identifiersInSetOrder"].index(i) for i in order], r01["positions"])

    def test_uniform_at_its_boundaries(self):
        for row in RV["uniform"]:
            with self.subTest(n=row["n"], words=row["words"]):
                next_word, taken = scripted(row["words"])
                self.assertEqual(rankings.uniform(next_word, row["n"]), row["choice"])
                self.assertEqual(len(taken) - 1, row["wordsDiscarded"])
                self.assertEqual((1 << 32) - ((1 << 32) % row["n"]), row["limit"])

    def test_uniform_refuses_an_n_outside_its_domain(self):
        for n in (0, -1, (1 << 32) + 1, True, 2.0, "3"):
            with self.assertRaises(rankings.RankingInputError):
                rankings.uniform(lambda: 0, n)

    def test_the_positions_from_scripted_words(self):
        for row in RV["scriptedPositions"]:
            with self.subTest(count=row["count"], words=row["words"]):
                next_word, taken = scripted(row["words"])
                self.assertEqual(rankings.rank_positions(next_word, row["count"]), row["positions"])
                # uniform(1) takes a word, and a discarded word is spent (§6.2v rule 4).
                self.assertEqual(len(taken), row["wordsTaken"])

    def test_the_first_k_ranks_are_the_first_k_choices(self):
        seed = bytes.fromhex(RV["A01"]["seed"])
        whole = rankings.rank_positions(rankings.WordStream(seed).next_word, 40)
        self.assertEqual(sorted(whole), list(range(40)))
        for k in (0, 1, 3, 15, 39, 40):
            prefix = rankings.rank_positions(rankings.WordStream(seed).next_word, 40, k)
            self.assertEqual(prefix, whole[:k], k)
        with self.assertRaises(rankings.RankingInputError):
            rankings.rank_positions(rankings.WordStream(seed).next_word, 40, 41)

    def test_forty_entries_read_five_blocks(self):
        want = BY_ID["A04"]["expect"]["rankings"][0]
        stream = rankings.WordStream(bytes.fromhex(want["seed"]))
        positions = rankings.rank_positions(stream.next_word, 40)
        self.assertEqual(positions, RV["fortyEntries"]["positions"])
        self.assertEqual(stream.words_taken, RV["fortyEntries"]["wordsTaken"])
        self.assertEqual((stream.words_taken + 7) // 8, RV["fortyEntries"]["blocksRead"])

    def test_another_round_and_another_digest_are_other_orders(self):
        r01 = RV["A01"]
        ids = r01["identifiersInSetOrder"]
        other_round = rankings.rank_identifiers(
            ids, r01["entrySetHash"], bytes.fromhex(BEACONS[33478517]["randomness"]))
        self.assertEqual(other_round[0].hex(), RV["sameSetAnotherRound"]["seed"])
        self.assertEqual(other_round[1], RV["sameSetAnotherRound"]["ranks"])
        other_digest = rankings.rank_identifiers(
            ids, RV["sameRoundAnotherDigest"]["entrySetHash"], bytes.fromhex(r01["randomness"]))
        self.assertEqual(other_digest[0].hex(), RV["sameRoundAnotherDigest"]["seed"])
        self.assertEqual(other_digest[1], RV["sameRoundAnotherDigest"]["ranks"])
        self.assertEqual(len({tuple(r01["ranks"]), tuple(other_round[1]), tuple(other_digest[1])}), 3)

    def test_inputs_that_are_not_a_digest_a_randomness_or_a_set_are_refused(self):
        r01 = RV["A01"]
        randomness = bytes.fromhex(r01["randomness"])
        for digest in (r01["entrySetHash"][7:], r01["entrySetHash"].upper(),
                       "sha256:" + "g" * 64, r01["entrySetHash"] + "0", None):
            with self.assertRaises(rankings.RankingInputError):
                rankings.ranking_seed(digest, randomness)
        for value in (randomness[:31], randomness + b"\x00", r01["randomness"]):
            with self.assertRaises(rankings.RankingInputError):
                rankings.ranking_seed(r01["entrySetHash"], value)
        with self.assertRaises(rankings.RankingInputError):
            rankings.rank_identifiers([], r01["entrySetHash"], randomness)


# ---------------------------------------------------------------------------
# §10.5 — the beacon record
# ---------------------------------------------------------------------------


def record(round_number: int, **changes) -> bytes:
    body: Dict[str, Any] = {
        "round": round_number,
        "randomness": BEACONS[round_number]["randomness"],
        "signature": BEACONS[round_number]["signature"],
    }
    for name, value in changes.items():
        if value is None:
            body.pop(name, None)
        else:
            body[name] = value
    return json.dumps(body, separators=(",", ":")).encode("utf-8")


class TestTheBeacon(unittest.TestCase):
    def test_the_four_recorded_rounds_verify_and_their_randomness_is_derived(self):
        for round_number, beacon in BEACONS.items():
            for raw in (record(round_number), record(round_number, randomness=None)):
                result = rankings.verify_beacon_document(raw, "test")
                self.assertEqual(result.outcome, rankings.BEACON_VERIFIED, round_number)
                self.assertEqual(result.round, round_number)
                self.assertEqual(result.randomness.hex(), beacon["randomness"])
                self.assertEqual(
                    hashlib.sha256(bytes.fromhex(beacon["signature"])).hexdigest(),
                    beacon["randomness"],
                )
            self.assertEqual(beacon["scheduledAtMs"], 1000 * (1692803367 + 3 * (round_number - 1)))

    def test_the_chain_hash_is_recomputed_from_the_parameters_the_prose_pins(self):
        text = section("### 10.5 The drand Quicknet beacon (1.24)", "---\n\n## 11. ")
        key = re.search(r"group public key \| `([0-9a-f]{192})`", text).group(1)
        seed = re.search(r"genesis seed \| `([0-9a-f]{64})`", text).group(1)
        chain = re.search(r"chain hash \| `([0-9a-f]{64})`", text).group(1)
        preimage = (struct.pack(">I", 3) + struct.pack(">q", 1692803367) + bytes.fromhex(key)
                    + bytes.fromhex(seed) + b"quicknet")
        self.assertEqual(hashlib.sha256(preimage).hexdigest(), chain)
        self.assertEqual(chain, MANIFEST["beacons"]["chain"])
        import quicknet
        self.assertEqual(quicknet.QUICKNET.public_key.hex(), key)
        self.assertEqual(quicknet.QUICKNET_CHAIN_HASH, chain)
        self.assertEqual(len("BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"), 43)
        self.assertEqual(quicknet.DST_G1_NUL, b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_")

    def test_a_record_is_refused_for_each_way_it_is_not_one(self):
        cases = {
            "not JSON": b"{",
            "not an object": b"[1,2]",
            "no round": json.dumps({"signature": BEACONS[33477412]["signature"]}).encode(),
            "round zero": record(33477412, round=0),
            "round a float": record(33477412).replace(b"33477412", b"33477412.0"),
            "round a boolean": record(33477412, round=True),
            "round beyond 2^53-1": record(33477412, round=1 << 53),
            "no signature": record(33477412, signature=None),
            "signature of 47 bytes": record(33477412, signature=BEACONS[33477412]["signature"][:-2]),
            "an undefined member": record(33477412, chain="quicknet"),
            "too long": b" " * (rankings.MAX_BEACON_RECORD_BYTES + 1),
            "not UTF-8": b"\xff\xfe",
        }
        for name, raw in cases.items():
            with self.subTest(name):
                result = rankings.verify_beacon_document(raw, "test")
                self.assertEqual(result.outcome, rankings.BEACON_MALFORMED)
                self.assertIsNone(result.randomness)

    def test_a_signature_that_is_not_the_rounds_fails_and_yields_no_randomness(self):
        other = BEACONS[33478517]["signature"]
        result = rankings.verify_beacon_document(
            record(33477412, signature=other, randomness=None), "test")
        self.assertEqual(result.outcome, rankings.BEACON_FAILED)
        self.assertEqual(result.why, "beaconDoesNotVerify")
        self.assertIsNone(result.randomness)

    def test_a_stated_randomness_is_compared_and_never_used(self):
        result = rankings.verify_beacon_document(
            record(33477412, randomness=BEACONS[33478517]["randomness"]), "test")
        self.assertEqual((result.outcome, result.why),
                         (rankings.BEACON_FAILED, "beaconRandomnessMismatch"))
        self.assertIsNone(result.randomness)

    def test_this_package_fetches_no_beacon(self):
        for name in ("draw_ranking.py", "entrant_inclusion.py"):
            with open(os.path.join(ROOT, "verifier", name), "rb") as handle:
                source = handle.read().decode("utf-8")
            for forbidden in ("urllib", "http_get", "socket", "from .fetch", "import fetch",
                              "requests", "drand.sh"):
                self.assertNotIn(forbidden, source, "%s mentions %s" % (name, forbidden))


# ---------------------------------------------------------------------------
# 3. Each rule, mutated, is caught by a named vector
# ---------------------------------------------------------------------------


class TestEveryMutationIsCaught(unittest.TestCase):
    """Each mutation replaces one rule of the runtime; the vector named for it must
    stop agreeing with its expectation. The unmutated runtime agrees with every
    vector (section 1), so each disagreement here is the mutation's."""

    def assertCaught(self, vector_id, patcher):
        self.assertEqual(disagreements(vector_id, run(vector_id)), [])
        with patcher:
            try:
                caught = bool(disagreements(vector_id, run(vector_id)))
            except Exception:  # a mutation that makes the runtime raise is caught
                caught = True
        self.assertTrue(caught, "the mutation survived %s" % vector_id)

    def assertSurvives(self, vector_id, patcher):
        with patcher:
            self.assertEqual(disagreements(vector_id, run(vector_id)), [])

    def test_the_rankings_tag_changed(self):
        self.assertCaught("A01", mock.patch.object(
            rankings, "RANKING_TAG", b"scorch:draw-candidate-ranking:drand-quicknet:v2"))

    def test_the_streams_tag_corrected(self):
        self.assertCaught("A01", mock.patch.object(
            rankings, "STREAM_TAG", b"scorch:draw-ranking-stream:v1"))

    def test_the_digest_fed_as_hex_text(self):
        self.assertCaught("A01", mock.patch.object(
            rankings, "digest_bytes", lambda value: value[7:].encode("ascii")))

    def test_the_zero_byte_left_out_of_the_seed(self):
        def without_separator(entry_set_hash, randomness):
            return hashlib.sha256(
                rankings.RANKING_TAG + rankings.digest_bytes(entry_set_hash) + randomness).digest()
        self.assertCaught("A01", mock.patch.object(rankings, "ranking_seed", without_separator))

    def test_the_randomness_left_out_of_the_seed(self):
        def without_randomness(entry_set_hash, randomness):
            return hashlib.sha256(
                rankings.RANKING_TAG + b"\x00" + rankings.digest_bytes(entry_set_hash)).digest()
        # A01 alone cannot tell a ranking that ignores the round from one that
        # reads it; A02, the same set under another round, can.
        self.assertCaught("A02", mock.patch.object(rankings, "ranking_seed", without_randomness))

    def test_words_read_little_endian(self):
        original = rankings.WordStream.next_word

        def little_endian(self):
            return struct.unpack("<I", struct.pack(">I", original(self)))[0]
        self.assertCaught("A01", mock.patch.object(rankings.WordStream, "next_word", little_endian))

    def test_one_block_reused_is_caught_at_forty_entries_and_not_at_four(self):
        class OneBlock(rankings.WordStream):
            def next_word(self):
                if self._offset == len(self._block) and self._block:
                    self._offset = 0
                    self.words_taken += 1
                    word = struct.unpack_from(">I", self._block, 0)[0]
                    self._offset = 4
                    return word
                return super().next_word()
        patcher = mock.patch.object(rankings, "WordStream", OneBlock)
        self.assertSurvives("A01", patcher)
        self.assertCaught("A04", mock.patch.object(rankings, "WordStream", OneBlock))

    def test_reduction_without_rejection_survives_every_hashed_vector_and_not_the_scripted_rows(self):
        def reducing(next_word, n):
            return next_word() % n
        with mock.patch.object(rankings, "uniform", reducing):
            for vector_id in ("A01", "A02", "A03", "A04", "A05", "A06"):
                self.assertEqual(disagreements(vector_id, run(vector_id)), [], vector_id)
            row = RV["scriptedPositions"][1]
            next_word, _taken = scripted(row["words"])
            self.assertNotEqual(rankings.rank_positions(next_word, row["count"]), row["positions"])

    def test_a_discarded_word_reused_and_a_last_word_not_taken(self):
        def reuses(next_word, n):
            limit = (1 << 32) - ((1 << 32) % n)
            word = next_word()
            return word % n if word < limit else (word - limit) % n
        row = RV["scriptedPositions"][1]
        with mock.patch.object(rankings, "uniform", reuses):
            next_word, taken = scripted(row["words"])
            rankings.rank_positions(next_word, row["count"])
            self.assertNotEqual(len(taken), row["wordsTaken"])
        original = rankings.uniform

        def skips_one(next_word, n):
            return 0 if n == 1 else original(next_word, n)
        with mock.patch.object(rankings, "uniform", skips_one):
            next_word, taken = scripted(row["words"])
            rankings.rank_positions(next_word, row["count"])
            self.assertNotEqual(len(taken), row["wordsTaken"])

    def test_ranking_on_the_snapshots_round_whatever_follows(self):
        first = mock.patch.object(rankings, "_round_in_force", lambda rounds: rounds[0])
        self.assertCaught("A02", first)
        self.assertCaught("A03", mock.patch.object(rankings, "_round_in_force", lambda r: r[0]))
        # A09 supplies only the superseded round's beacon: the mutation ranks with it.
        self.assertCaught("A09", mock.patch.object(rankings, "_round_in_force", lambda r: r[0]))

    def test_ranking_a_run_that_does_not_establish_the_round(self):
        original = rankings.verify_rankings

        def always_established(entries, classes, documents, walks, results, _est, words, *rest):
            return original(entries, classes, documents, walks, results, True, words, *rest)
        self.assertCaught("B10", mock.patch.object(rankings, "verify_rankings", always_established))

    def test_ranking_a_void_promotion(self):
        self.assertCaught("A07", mock.patch.object(rankings, "_void_of", lambda *a: None))

    def test_ranking_an_empty_promotion(self):
        self.assertCaught("A08", mock.patch.object(rankings, "_froze_nothing", lambda d: False))

    def test_a_signature_not_verified(self):
        def trusting(raw, origin):
            parsed = json.loads(raw.decode("utf-8"))
            return rankings.BeaconResult(
                origin, rankings.BEACON_VERIFIED, round=parsed["round"],
                randomness=hashlib.sha256(bytes.fromhex(parsed["signature"])).digest())
        self.assertCaught("B01", mock.patch.object(rankings, "verify_beacon_document", trusting))
        self.assertCaught("B03", mock.patch.object(rankings, "verify_beacon_document", trusting))

    def test_a_records_randomness_taken_instead_of_derived(self):
        def credulous(raw, origin):
            parsed = json.loads(raw.decode("utf-8"))
            return rankings.BeaconResult(
                origin, rankings.BEACON_VERIFIED, round=parsed["round"],
                randomness=bytes.fromhex(parsed["randomness"]))
        self.assertCaught("B02", mock.patch.object(rankings, "verify_beacon_document", credulous))

    def test_a_rank_statement_compared_by_membership_alone(self):
        original = rankings.verify_rankings

        def lenient(*args, **kwargs):
            report = original(*args, **kwargs)
            for outcome in report.statements:
                if outcome.holds_rank is not None:
                    outcome.outcome = rankings.AGREES
            return report
        self.assertCaught("B09", mock.patch.object(rankings, "verify_rankings", lenient))

    def test_a_reference_case_folded(self):
        original = inclusion.resolve_reference
        self.assertCaught("H04", mock.patch.object(
            inclusion, "resolve_reference", lambda r: original(r.lower())))

    def test_a_uuid_read_without_its_hyphens(self):
        original = inclusion.resolve_reference

        def lenient(reference):
            if re.match(r"^[0-9a-f]{32}\Z", reference):
                reference = "-".join((reference[:8], reference[8:12], reference[12:16],
                                      reference[16:20], reference[20:]))
            return original(reference)
        self.assertCaught("H04", mock.patch.object(inclusion, "resolve_reference", lenient))

    def test_membership_read_from_pages_that_did_not_recompute(self):
        self.assertCaught("B05", mock.patch.object(
            inclusion, "_set_state", lambda recomputed, walk: "recomputed"))

    def test_a_set_held_to_what_its_pages_state_with_no_bound_document(self):
        self.assertCaught("B12", mock.patch.object(inclusion, "_document_state", lambda r: "bound"))

    def test_not_frozen_said_of_a_run_not_read_whole(self):
        self.assertCaught("H08", mock.patch.object(inclusion, "_unread_after", lambda after: []))

    def test_inclusion_answered_over_a_failing_chain(self):
        self.assertCaught("B08", mock.patch.object(inclusion, "_CHAIN_INTEGRITY", ()))


# ---------------------------------------------------------------------------
# 4. What must never happen
# ---------------------------------------------------------------------------

#: Words that would read as a reason for an absence, or as a route (§6.2w).
REASON_WORDS = ("cancel", "revok", "invalid", "disqualif", "mail", "amoe", "digital", "late",
                "duplicate", "removed", "compensat", "refund", "fraud", "ineligib")


def inclusion_lines(report: Report) -> List[str]:
    return [line for line in report.lines if line.startswith("inclusion query ")]


class TestPrivacyAndWording(unittest.TestCase):
    def test_an_entry_id_is_never_printed(self):
        vector = BY_ID["H01"]
        report = run("H01")
        text = report.render() + report.to_json_text()
        for query in vector["queries"]["inclusion"]:
            reference = query["reference"]
            if "-" in reference:
                self.assertNotIn(reference, text)
                self.assertNotIn(reference.lower(), text)
                self.assertNotIn(reference.upper(), text)
                self.assertNotIn(reference.replace("-", "").lower(), text)
        forms = [row["referenceForm"] for row in report.draws["inclusion"]]
        self.assertEqual(forms, ["public-entry-id", "entry-id", "entry-id", "entry-id"])

    def test_a_rank_statements_entry_id_is_never_printed(self):
        report = run("A10")
        text = report.render() + report.to_json_text()
        reference = BY_ID["A10"]["queries"]["rankStatements"][1]["reference"]
        self.assertIn("-", reference)
        self.assertNotIn(reference, text)
        self.assertNotIn(reference.lower(), text)

    def test_a_malformed_reference_is_never_echoed(self):
        report = run("H04")
        text = report.render() + report.to_json_text()
        for query in BY_ID["H04"]["queries"]["inclusion"]:
            if query["reference"]:
                self.assertNotIn(query["reference"], text)
        self.assertNotIn("example.test", text)
        self.assertEqual(report.verdict(), Verdict.USAGE)
        self.assertFalse(report.of_kind(Kind.INTEGRITY))

    def test_an_email_address_is_looked_up_nowhere(self):
        with self.assertRaises(inclusion.ReferenceError_) as caught:
            inclusion.resolve_reference("entrant@example.test")
        self.assertNotIn("entrant", str(caught.exception))
        for reference in (None, 7, b"x", ["a"]):
            with self.assertRaises(inclusion.ReferenceError_):
                inclusion.resolve_reference(reference)

    def test_not_included_and_not_frozen_carry_no_reason_and_no_route(self):
        for vector_id in ("H02", "H03", "A08", "A05"):
            report = run(vector_id)
            for line in inclusion_lines(report):
                lowered = line.lower()
                for word in REASON_WORDS:
                    self.assertNotIn(word, lowered, "%s: %r in %s" % (vector_id, word, line))
            self.assertFalse(report.of_kind(Kind.INTEGRITY), vector_id)

    def test_included_names_no_route_no_person_and_no_right(self):
        report = run("H01")
        lines = inclusion_lines(report)
        self.assertEqual(len(lines), 4)
        for line in lines:
            lowered = line.lower()
            for word in REASON_WORDS:
                self.assertNotIn(word, lowered)
            self.assertIn("not a right to anything", line)
            self.assertIn("not who made the entry or who holds this reference", line)
        rows = report.draws["inclusion"]
        # The third reference is the entry that came by mail; nothing tells it apart.
        self.assertEqual({tuple(sorted(row)) for row in rows}, {tuple(sorted(rows[0]))})

    def test_receipt_is_not_inclusion(self):
        # H02: an entry received and acknowledged, and not in the frozen set.
        report = run("H02")
        outcomes = [row["outcome"] for row in report.draws["inclusion"]]
        self.assertEqual(outcomes, ["NOT_INCLUDED", "NOT_INCLUDED"])
        self.assertEqual(report.verdict(), Verdict.VERIFIED)
        self.assertIs(report.conformance["C19"].status, Status.CHECKED)
        line = inclusion_lines(report)[0]
        self.assertIn("never a finding", line)
        self.assertIn("says nothing of whether an entry was received or accepted", line)
        # H03: nothing frozen yet is a third answer, and neither of the other two.
        frozen = run("H03")
        self.assertEqual([r["outcome"] for r in frozen.draws["inclusion"]], ["NOT_FROZEN"])
        self.assertIn("That is not NOT INCLUDED", inclusion_lines(frozen)[0])
        self.assertIs(frozen.conformance["C19"].status, Status.NOT_EXERCISED)

    def test_two_references_to_one_entry_are_one_entry(self):
        report = run("H01")
        self.assertEqual(report.draws["inclusionDistinctEntries"], 3)
        self.assertEqual(len(report.draws["inclusion"]), 4)
        self.assertIn("naming 3 distinct entry/entries", report.conformance["C19"].detail)

    def test_no_rank_is_called_a_win(self):
        for vector_id in ("A01", "A04", "A05", "A10", "B09"):
            report = run(vector_id)
            ranking_lines = [l for l in report.lines if l.startswith(("ranking of", "rank statement"))]
            self.assertTrue(ranking_lines)
            for line in ranking_lines:
                lowered = line.lower()
                for claim in ("is the winner", "the winner is", "won the", "wins the",
                              "first prize", "grand prize", "selected as"):
                    self.assertNotIn(claim, lowered)
            for line in [l for l in report.lines if l.startswith("ranking of")]:
                if "RECOMPUTED over" in line:
                    self.assertIn("no rank and no identifier is a winner", line)
                    self.assertIn("nothing here shows that a draw was run", line)

    def test_a_ranking_is_never_reported_as_shown_fair_without_an_anchor(self):
        report = run("A01")
        row = report.draws["rankings"][0]
        self.assertIs(row["preCommitment"]["established"], False)
        self.assertIn("NOT ESTABLISHED", row["preCommitment"]["detail"])
        self.assertIn("publishedAt is the publisher's clock", row["preCommitment"]["detail"])
        self.assertEqual(report.draws["head"], {"seq": 4, "status": "supplied"})

    def test_a_confirmed_anchor_of_the_naming_entry_is_what_establishes_pre_commitment(self):
        calls = {}
        original = rankings.verify_rankings

        def with_an_answer(entries, classes, documents, walks, results, est, words, beacons,
                           statements, round_answers, where):
            calls["answers"] = dict(round_answers)
            return original(entries, classes, documents, walks, results, est, words, beacons,
                            statements, {5: ["ESTABLISHED"], 4: ["NOT_CONFIRMED"]}, where)
        with mock.patch.object(rankings, "verify_rankings", with_an_answer):
            report = run("A02")
        self.assertEqual(calls["answers"], {})     # this run examined no anchor
        row = report.draws["rankings"][0]
        self.assertEqual(row["namedBySeq"], 5)
        self.assertIs(row["preCommitment"]["established"], True)
        # The snapshot's own anchor does not establish a rescheduled round.
        with mock.patch.object(rankings, "verify_rankings",
                               lambda e, c, d, w, r, est, words, b, s, _a, where: original(
                                   e, c, d, w, r, est, words, b, s, {4: ["ESTABLISHED"]}, where)):
            self.assertIs(run("A02").draws["rankings"][0]["preCommitment"]["established"], False)

    def test_nothing_reads_the_close(self):
        # The close's document withheld: every inclusion answer is what it was.
        with tempfile.TemporaryDirectory() as scratch:
            target = os.path.join(scratch, "run")
            shutil.copytree(_dir("H01"), target)
            os.remove(os.path.join(target, "commitment-3.json"))
            report = run("H01", directory=target)
        self.assertEqual([r["outcome"] for r in report.draws["inclusion"]], ["INCLUDED"] * 4)
        self.assertEqual(report.verdict(), Verdict.INCOMPLETE)   # C11: the close's document
        for name in ("entrant_inclusion.py", "draw_ranking.py"):
            with open(os.path.join(ROOT, "verifier", name), "rb") as handle:
                source = handle.read().decode("utf-8")
            code = "\n".join(l for l in source.splitlines() if not l.lstrip().startswith(("#", '"')))
            self.assertNotIn("DRAW_DIGITAL_CLOSE", code)
            self.assertNotIn("close_entry_id", code)

    def test_a_page_that_carries_more_than_identifiers_is_refused_and_not_read(self):
        report = run("B11")
        text = report.render() + report.to_json_text()
        self.assertEqual(report.verdict(), Verdict.FAILED)
        self.assertNotIn("0192f0a0-1234-7abc-8def-0000000000d2", text)
        self.assertEqual(report.draws["inclusion"][0]["outcome"], "INCOMPLETE")


class Origin:
    """A01's run served over HTTPS — §9.1, §9.6 and §9.7 — recording every request."""

    BASE = "https://origin.test"

    def __init__(self, test):
        directory = _dir("A01")
        with open(os.path.join(directory, "entries.json"), "rb") as handle:
            self.entries = handle.read()
        self.documents = {}
        for seq in (2, 3, 4):
            with open(os.path.join(directory, "commitment-%d.json" % seq), "rb") as handle:
                self.documents[seq] = handle.read()
        self.ids = RV["A01"]["identifiersInSetOrder"]
        self.digest = RV["A01"]["entrySetHash"]
        self.requested: List[str] = []
        original = fetch.http_get
        fetch.http_get = self.get
        test.addCleanup(setattr, fetch, "http_get", original)

    def get(self, url, timeout=30.0, max_bytes=0):
        parsed = urllib.parse.urlparse(url)
        self.requested.append(url.split(self.BASE, 1)[1])
        if parsed.path == "/api/transparency/entries":
            return self.entries, {}
        match = re.match(r"^/api/transparency/commitments/(\d+)$", parsed.path)
        if match:
            return self.documents[int(match.group(1))], {}
        if parsed.path == "/api/transparency/entry-sets/4":
            query = urllib.parse.parse_qs(parsed.query)
            after = query.get("after", [None])[0]
            limit = int(query.get("limit", ["500"])[0])
            window = [i for i in self.ids if after is None or i > after]
            body = {
                "documentVersion": 1, "commitment": "draw_snapshot", "seq": 4, "drawOpenSeq": 2,
                "entryCount": len(self.ids), "entrySetHash": self.digest, "after": after,
                "limit": limit, "entries": window[:limit],
                "nextAfter": window[limit - 1] if len(window) > limit else None,
            }
            return json.dumps(body, separators=(",", ":")).encode("utf-8"), {}
        raise fetch.classify_status(404, url)


class TestTheReferenceLeavesNothingOnTheWire(unittest.TestCase):
    def requests_for(self, queries):
        origin = Origin(self)
        artifacts = load_from_https(Origin.BASE, entry_set_page_limit=2)
        report = verify_artifacts(artifacts, inclusion_queries=queries)
        return origin.requested, report

    def test_a_query_changes_no_request(self):
        ids = RV["A01"]["identifiersInSetOrder"]
        without, _ = self.requests_for([])
        absent = "0" * 64
        for reference in ids + [absent, BY_ID["H01"]["queries"]["inclusion"][1]["reference"]]:
            with self.subTest(reference=reference[:8]):
                requested, report = self.requests_for([(2, reference)])
                self.assertEqual(requested, without)
                row = report.draws["inclusion"][0]
                self.assertEqual(row["outcome"], "NOT_INCLUDED" if reference == absent else "INCLUDED")
        # The walk carries only its own cursors: no request names a reference
        # but the one identifier that is a page's last, which every walk sends.
        cursors = [urllib.parse.parse_qs(urllib.parse.urlparse(r).query).get("after", [None])[0]
                   for r in without if "/entry-sets/" in r]
        self.assertEqual(cursors, [None, ids[1]])
        self.assertFalse(any("/entry-sets/3" in r for r in without))    # the close is never asked

    def test_the_answer_is_read_only_after_the_whole_walk(self):
        # An origin that serves the first page and then fails: nothing is answered
        # from the page that did arrive, though the reference is on it.
        origin = Origin(self)
        honest = origin.get

        def first_page_only(url, timeout=30.0, max_bytes=0):
            if "/entry-sets/4" in url and "after=" in url:
                origin.requested.append(url.split(Origin.BASE, 1)[1])
                raise fetch.classify_status(503, url)
            return honest(url, timeout, max_bytes)
        fetch.http_get = first_page_only
        report = verify_artifacts(
            load_from_https(Origin.BASE, entry_set_page_limit=2),
            inclusion_queries=[(2, RV["A01"]["identifiersInSetOrder"][0])],
        )
        row = report.draws["inclusion"][0]
        self.assertEqual((row["outcome"], row["why"]), ("UNAVAILABLE", "setNotObtained"))


class TestTheRunsOwnVerdictDecidesTheRoundInForce(unittest.TestCase):
    def test_a_forged_beacon_does_not_unsettle_an_honest_logs_round_in_force(self):
        forged = record(33478517, signature=BEACONS[33477412]["signature"], randomness=None)
        report = run("A02", beacon_documents=[("forged-beacon", forged)])
        self.assertEqual(report.verdict(), Verdict.FAILED)        # the forged record's finding
        line = [l for l in report.lines if "round in force" in l and "reschedule(s)" in l]
        self.assertEqual(len(line), 1)
        self.assertIn("its round in force is drand Quicknet round 33478517", line[0])
        self.assertNotIn("NOT reported", line[0])
        # ... and no ranking is reported beside a record that failed, though a
        # genuine record of the same round is in the directory.
        row = report.draws["rankings"][0]
        self.assertEqual((row["outcome"], row["why"]), ("FAILED", "beaconDoesNotVerify"))
        self.assertTrue(report.draws["runEstablishesRoundsInForce"])
        integrity = report.of_kind(Kind.INTEGRITY)
        self.assertEqual(len(integrity), 1)
        self.assertIn("no finding about any entry, document, entry set or the chain",
                      integrity[0].message)

    def test_a_statement_that_differs_accuses_the_statement_and_not_the_chain(self):
        report = run("B09")
        integrity = report.of_kind(Kind.INTEGRITY)
        self.assertEqual(len(integrity), 3)
        for finding in integrity:
            self.assertIn("a finding about the statement the operator supplied", finding.message)
            self.assertIn("no finding about any entry, document, entry set or the chain",
                          finding.message)
        for code in ("C1", "C2", "C11", "C12"):
            self.assertIs(report.conformance[code].status, Status.CHECKED, code)
        self.assertIs(report.conformance["C18"].status, Status.FAILED)

    def test_a_missing_beacon_is_no_finding(self):
        report = run("A09")
        self.assertEqual(report.verdict(), Verdict.VERIFIED)
        self.assertEqual(report.findings and [f for f in report.findings
                                              if f.kind is not Kind.NOTE], [])
        self.assertIs(report.conformance["C18"].status, Status.NOT_EXERCISED)
        self.assertIn("NOT USED — a reschedule superseded this round",
                      "\n".join(report.lines))

    def test_a_run_that_is_not_verified_ranks_nothing_whatever_it_is_handed(self):
        for vector_id in ("B05", "B06", "B07", "B08", "B10", "B11", "B12", "B13"):
            report = run(vector_id)
            for row in report.draws["rankings"]:
                self.assertEqual((row["outcome"], row["why"]), ("INCOMPLETE", "notEstablished"))
                self.assertNotIn("ranks", row)
                self.assertNotIn("seed", row)
            self.assertIsNot(report.conformance["C18"].status, Status.CHECKED, vector_id)
            self.assertFalse(report.draws["runEstablishesRoundsInForce"])


class TestNothingSuppliedReadsAsSpec123(unittest.TestCase):
    def test_a_run_with_no_beacon_statement_or_query_gains_nothing(self):
        directories = [
            os.path.join(ROOT, "fixtures", "spec-1.14", "p01-sealed-close-honest-snapshot"),
            os.path.join(ROOT, "fixtures", "spec-1.20", "q02-two-reschedules"),
            os.path.join(ROOT, "fixtures", "spec-1.12", "w01-honest-void"),
            os.path.join(ROOT, "fixtures", "dev-chain"),
        ]
        for directory in directories:
            with self.subTest(directory=os.path.basename(directory)):
                report = verify_artifacts(load_from_directory(directory))
                payload = report.to_json()
                self.assertNotIn("draws", payload)
                self.assertIsNone(report.draws)
                self.assertIs(report.conformance["C18"].status, Status.NOT_EXERCISED)
                self.assertIs(report.conformance["C19"].status, Status.NOT_EXERCISED)
                for line in report.lines:
                    self.assertFalse(line.startswith(("beacon record", "ranking of", "inclusion query ")))
                for finding in report.findings:
                    self.assertNotIn("§6.2v", finding.message)
                    self.assertNotIn("§6.2w", finding.message)
                for name in report.counters:
                    self.assertNotIn("beacon", name)
                    self.assertNotIn("ranking", name)

    def test_c18_says_why_nothing_was_ranked_when_a_snapshot_has_no_beacon(self):
        report = verify_artifacts(load_from_directory(
            os.path.join(ROOT, "fixtures", "spec-1.14", "p01-sealed-close-honest-snapshot")))
        detail = report.conformance["C18"].detail
        self.assertIn("1 supported draw_snapshot(s): 0 ranking(s) recomputed", detail)
        self.assertIn("no beacon record was supplied", detail)
        self.assertEqual(report.verdict(), Verdict.VERIFIED)

    def test_a_beacon_file_in_a_directory_is_read_by_its_name_and_its_round_from_the_record(self):
        with tempfile.TemporaryDirectory() as scratch:
            target = os.path.join(scratch, "run")
            shutil.copytree(_dir("A01"), target)
            os.rename(os.path.join(target, "beacon-33477412.json"),
                      os.path.join(target, "beacon-misnamed-1.json"))
            report = run("A01", directory=target)
            self.assertEqual(disagreements("A01", report), [])
            with open(os.path.join(target, "beacon-broken.json"), "wb") as handle:
                handle.write(b"not json at all")
            broken = run("A01", directory=target)
        self.assertEqual(broken.verdict(), Verdict.FAILED)
        self.assertIn("refused as MALFORMED", broken.of_kind(Kind.INTEGRITY)[0].message)


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------


def cli(*arguments):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(arguments))
    return code, out.getvalue()


class TestTheCommandLine(unittest.TestCase):
    P01 = os.path.join(ROOT, "fixtures", "spec-1.14", "p01-sealed-close-honest-snapshot")
    BEACON = os.path.join(VECTORS, "a01-ranking-recomputed", "beacon-33477412.json")

    def test_a_beacon_given_by_flag_ranks_a_directory_that_holds_none(self):
        code, text = cli("--dir", self.P01, "--beacon", self.BEACON, "--json")
        payload = json.loads(text)
        self.assertEqual((code, payload["verdict"]), (0, "VERIFIED"))
        self.assertEqual(payload["draws"]["rankings"][0]["ranks"], RV["A01"]["ranks"])
        self.assertEqual(payload["conformance"]["C18"]["status"], "checked")

    def test_ranks_limits_what_is_listed_and_not_what_is_computed(self):
        order = RV["A01"]["ranks"]
        code, text = cli("--dir", self.P01, "--beacon", self.BEACON, "--ranks", "2", "--json",
                         "--rank-statement", "2", "4", order[3])
        payload = json.loads(text)
        self.assertEqual(code, 0)
        row = payload["draws"]["rankings"][0]
        self.assertEqual((row["ranks"], row["ranksListed"], row["entryCount"]), (order[:2], 2, 4))
        self.assertEqual(payload["draws"]["rankStatements"][0]["outcome"], "AGREES")
        code, _ = cli("--dir", self.P01, "--ranks", "-1")
        self.assertEqual(code, 4)

    def test_an_inclusion_query_by_flag(self):
        code, text = cli("--dir", self.P01, "--entrant-inclusion", "2",
                         "0192F0A0-1234-7ABC-8DEF-0000000000A1")
        self.assertEqual(code, 0)
        self.assertIn("INCLUDED", text)
        self.assertNotIn("0192F0A0-1234-7ABC-8DEF-0000000000A1", text)
        self.assertNotIn("0192f0a0-1234-7abc-8def-0000000000a1", text)
        self.assertIn("9a099a9a89c0e91ac4ad41c4347525e0f1932fa03ef0b30c3032dcabdedc9071", text)

    def test_a_malformed_query_is_a_usage_error_before_anything_runs_and_is_not_echoed(self):
        for arguments in (
            ("--entrant-inclusion", "2", "entrant@example.test"),
            ("--entrant-inclusion", "2", "ABCDEF" + "0" * 58),
            ("--entrant-inclusion", "0", "0" * 64),
            ("--entrant-inclusion", "02", "0" * 64),
            ("--entrant-inclusion", "two", "0" * 64),
            ("--rank-statement", "2", "0", "0" * 64),
            ("--rank-statement", "2", "1", "not-a-reference"),
            ("--beacon", os.path.join(VECTORS, "no-such-file.json")),
        ):
            with self.subTest(arguments=arguments[:2]):
                code, text = cli("--dir", self.P01, *arguments)
                self.assertEqual(code, 4)
                self.assertIn("VERDICT: USAGE ERROR", text)
                self.assertNotIn("example.test", text)
                self.assertNotIn("ABCDEF", text)
                self.assertNotIn("entries read", text)

    def test_the_help_names_the_three_options_and_claims_no_win(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            main(["--help"])
        text = " ".join(out.getvalue().split())
        for flag in ("--beacon", "--rank-statement", "--entrant-inclusion", "--ranks"):
            self.assertIn(flag, text)
        self.assertIn("never as a win", text)
        self.assertIn("Included is not identity, eligibility or a prize", text)


# ---------------------------------------------------------------------------
# The document, the report and the version
# ---------------------------------------------------------------------------


class TestTheDocumentAndTheReport(unittest.TestCase):
    def test_the_version_and_its_box(self):
        spec = _spec()
        self.assertEqual(SPEC_VERSION, "1.32")
        self.assertEqual(verifier.SPEC_VERSION, "1.32")
        self.assertIn("**Version:** 1.32.", spec[:200])
        self.assertRegex(spec, r"(?m)^\| 1\.24 \| ")

    def test_the_new_sections_stand_where_the_document_says(self):
        spec = _spec()
        order = [spec.index(h) for h in (
            "### 6.2u ", "### 6.2v The draw's ranking (1.24)", "### 6.2w Entrant inclusion (1.24)",
            "### 6.3 The entry preimage", "### 10.4 OpenTimestamps",
            "### 10.5 The drand Quicknet beacon (1.24)", "## 11. What verification proves",
            "## 12. Conformance", "### 13.28 ", "### 13.29 The draw's ranking and entrant inclusion")]
        self.assertEqual(order, sorted(order))

    def test_the_conformance_rows_and_their_count(self):
        twelve = " ".join(section("## 12. Conformance", "## 13. ").split())
        self.assertIn("| **C18** |", twelve)
        self.assertIn("| **C19** |", twelve)
        self.assertIn("nineteen MUSTs", twelve)
        self.assertEqual(len(CONFORMANCE_ITEMS), 19)
        self.assertEqual(list(CONFORMANCE_ITEMS)[-2:], ["C18", "C19"])
        self.assertIn("**What was read from the publisher's source.**", twelve)

    def test_the_limit_is_printed_and_says_what_the_document_says(self):
        self.assertEqual(len(LIMITS), 20)   # 19 until SPEC 1.32 added its own, after this one
        printed = LIMITS[18]
        self.assertTrue(printed.startswith(
            "19. A RECOMPUTED RANKING SHOWS AN ORDER, AND AN INCLUSION ANSWER SHOWS MEMBERSHIP OF "
            "ONE SET \u2014 NEITHER SHOWS A DRAW, A WINNER, A PERSON OR A RIGHT (1.24)."))
        self.assertEqual([t.split(". ", 1)[0] for t in LIMITS], [str(n) for n in range(1, 21)])
        eleven = " ".join(section("## 11. What verification proves", "## 12. ").split())
        self.assertIn("19. **A recomputed ranking shows an order, and an inclusion answer shows "
                      "membership of one set", eleven)
        for phrase in ("IT IS NOT A RESULT", "SELECTION IS NOT ARITHMETIC",
                       "RECEIPT IS NOT ACCEPTANCE AND ACCEPTANCE IS NOT INCLUSION",
                       "a threshold of the network's operators"):
            self.assertIn(phrase, printed)
        self.assertIn("Receipt is not acceptance and acceptance is not inclusion", eleven)
        self.assertIn("a draw is publicly verifiable today",
                      NOT_SERVICEABLE_AGAINST_THE_LIVE_PUBLISHER)

    def test_section_13_29_prints_what_the_manifest_holds(self):
        text = _spec().split("### 13.29 The draw's ranking and entrant inclusion (1.24)", 1)[1]
        r01 = RV["A01"]
        for value in [r01["seed"], r01["streamBlock0"], r01["streamBlock1"], r01["entrySetHash"],
                      RV["sameSetAnotherRound"]["seed"], RV["sameRoundAnotherDigest"]["seed"]]:
            self.assertIn(value, text)
        for rank, identifier in enumerate(r01["ranks"], 1):
            self.assertIn("rank %d  %s" % (rank, identifier), text)
        for beacon in BEACONS.values():
            self.assertIn(beacon["signature"], text)
            self.assertIn(beacon["randomness"], text)
        for vector in MANIFEST["vectors"]:
            self.assertIn("| **%s** | %s |" % (vector["id"], vector["title"]), text)

    def test_the_prose_states_each_rule_the_implementation_keeps(self):
        v = " ".join(section("### 6.2v ", "### 6.2w ").split())
        w = " ".join(section("### 6.2w ", "### 6.3 ").split())
        for sentence in (
            "seed = SHA256( C || 0x00 || D || R )",
            "**`uniform(1)` still takes one word**",
            "It MUST NOT fall back to the snapshot's own round",
            "**It is not a win.**",
            "No ranking is reported beside a record that failed",
        ):
            self.assertIn(sentence, v)
        for sentence in (
            "**Three states, and a verifier reaches one.**",
            "**There is no third form.**",
            "**Only of a set recomputed whole.**",
            "**The reference stays where it is.**",
            "**A code key is never shown.**",
            "**Nothing reads the close.**",
            "**Not included is not a reason.**",
            "**Nothing depends on an acknowledgement having arrived.**",
        ):
            self.assertIn(sentence, w)

    def test_the_readme_states_the_version_and_the_new_checks(self):
        with open(os.path.join(ROOT, "README.md"), "rb") as handle:
            readme = handle.read().decode("utf-8")
        self.assertIn("**version 1.32**", readme)
        with open(os.path.join(ROOT, "IMPLEMENTATION.md"), "rb") as handle:
            self.assertIn("fixtures/spec-1.24/", handle.read().decode("utf-8"))
        self.assertIn("--entrant-inclusion", readme)
        self.assertIn("--beacon", readme)


if __name__ == "__main__":
    unittest.main()
