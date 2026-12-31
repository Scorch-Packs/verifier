"""SPEC 1.23 in the verifier: entry format 6, the supply scan (C16) and a holder's
supply evidence (C17) — sections 6.2p to 6.2u, 11.18 and 13.28.

``tests/test_spec_1_23_vectors.py`` holds the vectors' own bytes; this file holds
the RUNTIME to them. What is held, kept apart:

1. **Every one of the seventy-six cases is what its hand-written expectation says**,
   read from the CLI's ``--json`` report: the verdict, the chain's own findings and
   each named entry's class, the head and its status, every roster's document
   outcome, the scan's completeness and each of its findings under rules 2-5,
   every evidence document's outcome, reason, slot, generation, card, roster record
   and supersession, and how many distinct issuances were established. The
   expectations are hand-written in ``fixtures/spec-1.23/generate.py``; nothing of
   the runtime produced them, and nothing here was taken from the generator.
2. **The arithmetic, rebuilt by hand from section 6.3 and section 6.2p** with
   ``hashlib`` and ``struct`` and nothing of this package: every format-6 entry hash
   of chain C, and the three derived values for one generation.
3. **Each high-consequence check, mutated, is caught by a named vector** —
   so a vector that passes is shown to exercise the check, not to pass around it.
4. **Hostile and resource-heavy inputs** end in an outcome, never a traceback.
5. **What a result does not say**: no head is ever more than ``supplied``, no outcome
   speaks of holding, and C16 and C17 never read as checked on what they did not do.
6. **A roster row against the card's own record (section 6.2q), by every route** a
   metadata object can come by, with evidence or none, and section 13.28's Y01-Y06
   through the runtime.
7. **C16 is decided on the run**: no format-6 entry is nothing to scan, whatever
   evidence lies beside it (B2).
8. **Rule 2 after a repeated edition**: the row that repeats an edition still
   names its card and states its hash (R1's nonblocking 1).

This file is ASCII.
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
import tempfile
import unittest
from unittest import mock

from verifier import chain, commitment_document, supply
from verifier.__main__ import main, verify_artifacts
from verifier.chain import (
    CARD_ISSUANCE,
    CARD_SUPERSESSION,
    SUPPLY_ROSTER,
    SUPPORTED,
    Category,
    EntryError,
    classify_entry,
    entry_hash,
    entry_preimage,
    parse_entries,
    parse_entry,
    verify_chain,
)
from verifier.fetch import leafless_seqs, load_from_directory
from verifier.report import Kind, Status

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "fixtures", "spec-1.23")
with io.open(os.path.join(FIXTURES, "MANIFEST.json"), encoding="ascii") as _handle:
    MANIFEST = json.load(_handle)
VECTORS = MANIFEST["vectors"]
BY_ID = {v["id"]: v for v in VECTORS}

CLASS_WORDS = {
    "malformed": chain.MALFORMED,
    "unsupported format": chain.UNSUPPORTED_FORMAT,
    "unsupported type": chain.UNSUPPORTED_TYPE,
}
INTEGRITY = (Category.LINK, Category.ORDER, Category.MALFORMED, Category.HASH,
             Category.DRAW_LIFECYCLE)
AVAILABILITY = (Category.EMPTY, Category.FRAGMENT, Category.CORRECTION, Category.DRAW_OPEN_ABSENT)


def _dir(vector_id):
    return os.path.join(FIXTURES, BY_ID[vector_id]["dir"])


def _cli(directory):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = main(["--dir", directory, "--json"])
    return code, json.loads(buffer.getvalue())


def _report(directory):
    return verify_artifacts(load_from_directory(directory))


def _elements(vector_id):
    with io.open(os.path.join(_dir(vector_id), "entries.json"), encoding="ascii") as handle:
        return json.load(handle)["entries"]


def _evidence(supply_json, file_name):
    found = [row for row in supply_json["evidence"] if row["file"] == file_name]
    assert len(found) == 1, (file_name, supply_json["evidence"])
    return found[0]


_CACHE = {}


def _run(vector_id):
    if vector_id not in _CACHE:
        _CACHE[vector_id] = _cli(_dir(vector_id))
    return _CACHE[vector_id]


# ---------------------------------------------------------------------------
# 1. Every vector is what its hand-written expectation says
# ---------------------------------------------------------------------------


class TestEveryVectorIsWhatTheManifestSays(unittest.TestCase):
    def test_there_are_seventy_six_and_every_one_runs(self):
        self.assertEqual(len(VECTORS), 76)
        self.assertEqual(sum(1 for v in VECTORS if v["id"].startswith("G")), 12)

    def test_the_verdict_and_its_exit_code(self):
        exits = {"VERIFIED": 0, "FAILED": 1, "INCOMPLETE": 2}
        for vector in VECTORS:
            with self.subTest(vector=vector["id"]):
                code, report = _run(vector["id"])
                self.assertEqual(report["verdict"], vector["expect"]["verdict"])
                self.assertEqual(code, exits[vector["expect"]["verdict"]])

    def test_the_chain_s_own_findings_and_every_named_class(self):
        for vector in VECTORS:
            expect = vector["expect"]
            with self.subTest(vector=vector["id"]):
                entries, _refusals, _notes = parse_entries(
                    {"entriesFormatVersion": 1, "count": len(_elements(vector["id"])),
                     "entries": _elements(vector["id"])}, "x")
                verdict = verify_chain(entries)
                integrity = [p for p in verdict.problems if p.category in INTEGRITY]
                capability = [p for p in verdict.problems if p.category == Category.CAPABILITY]
                self.assertEqual(len(integrity), expect["chain"]["integrity"])
                self.assertEqual(len(capability), expect["chain"]["capability"])
                if "availability" in expect["chain"]:
                    availability = [p for p in verdict.problems if p.category in AVAILABILITY]
                    self.assertEqual(len(availability), expect["chain"]["availability"])
                for row in expect.get("entries", []):
                    index = [i for i, e in enumerate(entries) if e.seq == row["seq"]][0]
                    if row["class"] == "hash":
                        self.assertEqual(verdict.classes[index], SUPPORTED)
                        self.assertNotEqual(entry_hash(entries[index]), entries[index].entry_hash)
                    else:
                        self.assertEqual(verdict.classes[index], CLASS_WORDS[row["class"]])

    def test_the_head_and_its_status(self):
        for vector in VECTORS:
            with self.subTest(vector=vector["id"]):
                head = _run(vector["id"])[1]["supply"]["head"]
                want = vector["expect"]["head"]
                self.assertEqual((head["seq"], head["entryHash"], head["status"]),
                                 (want["seq"], want["entryHash"], want["status"]))
                self.assertEqual(head["status"], "supplied")

    def test_every_roster_s_document(self):
        for vector in VECTORS:
            with self.subTest(vector=vector["id"]):
                got = _run(vector["id"])[1]["supply"]["rosters"]
                self.assertEqual([(r["seq"], r["document"]) for r in got],
                                 [(r["seq"], r["document"]) for r in vector["expect"]["rosters"]])

    def test_the_scan(self):
        def key(row):
            return json.dumps(row, sort_keys=True)

        for vector in VECTORS:
            want = vector["expect"]["supplyScan"]
            with self.subTest(vector=vector["id"]):
                got = _run(vector["id"])[1]["supply"]["supplyScan"]
                self.assertIs(got["complete"], want["complete"])
                self.assertEqual(got["companionRule"], want["companionRule"])
                self.assertEqual(got.get("incompleteBecause"), want.get("incompleteBecause"))
                for name in ("repeatedSupplyTags", "editionsRosteredMoreThanOnce",
                             "metadataRosteredMoreThanOnce", "cardsRosteredMoreThanOnce",
                             "rosterRangeFindings"):
                    self.assertEqual(sorted(map(key, got[name])), sorted(map(key, want[name])),
                                     name)

    def test_every_evidence_document(self):
        for vector in VECTORS:
            want_all = vector["expect"].get("evidence", [])
            with self.subTest(vector=vector["id"]):
                got_all = _run(vector["id"])[1]["supply"]["evidence"]
                self.assertEqual(sorted(r["file"] for r in got_all),
                                 sorted(r["file"] for r in want_all))
                for want in want_all:
                    got = _evidence(_run(vector["id"])[1]["supply"], want["file"])
                    for member, value in want.items():
                        self.assertEqual(got.get(member), value, (want["file"], member))
                    # Outcomes that do not open state no slot; those that do, state
                    # it (12's C17).
                    if got["outcome"] in ("not_superseded", "superseded", "issued"):
                        self.assertIn("card", got)
                        self.assertIn(got["rosterRecord"], ("agrees", "not compared"))

    def test_distinct_issuances_and_the_proof(self):
        self.assertEqual(_run("G05")[1]["supply"]["distinctIssuancesEstablished"], 1)
        self.assertEqual(len(_run("G05")[1]["supply"]["evidence"]), 2)
        report = _report(_dir("G07"))
        self.assertEqual(report.conformance["C4"].status, Status.CHECKED)


# ---------------------------------------------------------------------------
# 2. The arithmetic, by hand
# ---------------------------------------------------------------------------


def _hand_preimage(element):
    """Section 6.3 at format 6, written here from the prose with struct alone."""
    types = {"daily_root": 0, "correction": 1, "card_issuance": 5, "supply_roster": 8,
             "card_supersession": 9}
    prev = b"\x00" * 32 if element["prevEntryHash"] is None else bytes.fromhex(
        element["prevEntryHash"])
    reason = element["correctionReason"].encode("utf-8")
    salt = bytes.fromhex(element["salt"])
    out = (b"scorch:entry:v1" + prev + bytes.fromhex(element["merkleRoot"])
           + struct.pack(">QQQ", element["seq"], element["publishedAt"], element["leafCount"])
           + struct.pack(">I", element["formatVersion"])
           + struct.pack(">B", types[element["entryType"]])
           + struct.pack(">Q", element["correctsSeq"])
           + struct.pack(">I", len(reason)) + reason
           + struct.pack(">I", len(salt)) + salt)
    if element["formatVersion"] >= 2:
        stats = element["tierStats"]
        out += struct.pack(">I", len(stats))
        for tier in stats:
            name = tier["tier"].encode("utf-8")
            out += struct.pack(">I", len(name)) + name + struct.pack(
                ">QQQ", tier["cards"], tier["distinctHolders"], tier["topHolderCards"])
            if element["formatVersion"] >= 3:
                out += struct.pack(">Q", tier["companyCards"])
    if element["formatVersion"] in (4, 5, 6):
        out += struct.pack(">Q", element.get("drawOpenSeq", 0))
    if element["formatVersion"] == 6:
        tag = bytes.fromhex(element["supplyTag"])
        out += struct.pack(">I", 32) + tag
    return out


class TestTheArithmeticByHand(unittest.TestCase):
    def test_every_entry_of_chain_c_reproduces_by_hand_and_by_the_package(self):
        for element in _elements("G01"):
            with self.subTest(seq=element["seq"]):
                hand = _hand_preimage(element)
                self.assertEqual(hashlib.sha256(hand).hexdigest(), element["entryHash"])
                entry = parse_entry(element)
                self.assertEqual(entry_preimage(entry), hand)
                if element["formatVersion"] == 6:
                    self.assertEqual(len(hand), 204)

    def test_the_supply_tag_is_last_and_is_32_raw_bytes(self):
        element = dict(_elements("G01")[8])
        self.assertEqual(element["seq"], 9)
        preimage = entry_preimage(parse_entry(element))
        self.assertEqual(preimage[-36:], struct.pack(">I", 32) + bytes.fromhex(element["supplyTag"]))
        # Hashing the 64 characters, or leaving the field out, is another hash.
        without = preimage[:-36]
        self.assertNotEqual(hashlib.sha256(without).hexdigest(), element["entryHash"])

    def test_one_generation_s_values_by_hand(self):
        secret = bytes.fromhex("809fecfb90b69eea06df80801a9b9169e64e4b1283e37b1bd6c4d7c25f8d6fa3")
        closing = bytes.fromhex("d5e3ea2c8007340617fc236f82975e9b4e27c0811ebe2fb82b20a96b9de3a8a4")
        tag = hashlib.sha256(b"scorch:supply:open-tag:v1" + secret).digest()
        commit = hashlib.sha256(b"scorch:supply:open-commit:v1" + secret).digest()
        edition = b"1a2b3c4d-00e2-4a00-8000-00000000000a"
        generation = hashlib.sha256(
            b"scorch:supply:generation:v1" + struct.pack(">I", len(edition)) + edition
            + struct.pack(">QQ", 2, 1) + commit + closing).digest()
        self.assertEqual(tag.hex(), "51838cd2a2ce7ec69fe9f964868bdcf5129a4fa3c01112e829019cbb02e18fc8")
        self.assertEqual(commit.hex(), "eb070ba3afd1bb253c368d029303277b0a7b1745a5fefe93e4f41e437aa0b4a7")
        self.assertEqual(generation.hex(), "fa47541925606cf1d59102ab4a3e653c803f5699a88b1bbec1d093db36cfe1ac")
        self.assertEqual(supply.opening_tag(secret), tag)
        self.assertEqual(supply.opening_commitment(secret), commit)
        self.assertEqual(supply.generation_commitment(edition.decode(), 2, 1, commit, closing),
                         generation)
        self.assertEqual(len(supply.generation_commitment_preimage(edition.decode(), 2, 1, commit,
                                                                   closing)), 147)

    def test_the_bytes_are_8_and_9_and_no_earlier_byte_moved(self):
        self.assertEqual(chain.ENTRY_TYPE_CODES[SUPPLY_ROSTER], 8)
        self.assertEqual(chain.ENTRY_TYPE_CODES[CARD_SUPERSESSION], 9)
        self.assertEqual(chain.ENTRY_TYPE_CODES[CARD_ISSUANCE], 5)
        self.assertEqual(chain.leaf_format_for(6, CARD_ISSUANCE), 4)
        self.assertIsNone(chain.leaf_format_for(6, SUPPLY_ROSTER))
        self.assertIsNone(chain.leaf_format_for(6, CARD_SUPERSESSION))
        self.assertTrue(chain.commits_document(6, SUPPLY_ROSTER))
        self.assertTrue(chain.commits_nothing(6, CARD_SUPERSESSION))
        # The two new names are not registered at formats 4 and 5 (X29g).
        for version in (4, 5):
            self.assertNotIn(SUPPLY_ROSTER, chain.registered_entry_types(version))
            self.assertNotIn(CARD_SUPERSESSION, chain.registered_entry_types(version))
        for version in (1, 2, 3):
            element = dict(_elements("G01")[1], formatVersion=version, tierStats=[])
            with self.assertRaises(EntryError):
                parse_entry(element)


# ---------------------------------------------------------------------------
# 3. Each high-consequence check, mutated, is caught by a named vector
# ---------------------------------------------------------------------------


def _supply_of(vector_id):
    report = _report(_dir(vector_id))
    return report, report.supply


def _outcomes(supply_json):
    return {row["file"]: (row["outcome"], row.get("reason")) for row in supply_json["evidence"]}


def _expected_outcomes(vector_id):
    return {row["file"]: (row["outcome"], row.get("reason"))
            for row in BY_ID[vector_id]["expect"].get("evidence", [])}


class TestEveryMutationIsCaught(unittest.TestCase):
    """Each mutation replaces one rule of the runtime, and the vector named for it
    must stop agreeing with its expectation. The unmutated runtime agrees with every
    one (section 1 above), so each disagreement here is the mutation's."""

    def assertCaught(self, vector_id, patcher):
        _report_before, before = _supply_of(vector_id)
        self.assertEqual(_outcomes(before), _expected_outcomes(vector_id))
        with patcher:
            report, after = _supply_of(vector_id)
        scan = after["supplyScan"]
        want = BY_ID[vector_id]["expect"]
        caught = (
            _outcomes(after) != _expected_outcomes(vector_id)
            or scan["complete"] is not want["supplyScan"]["complete"]
            or scan["companionRule"] != want["supplyScan"]["companionRule"]
            or len(scan["repeatedSupplyTags"]) != len(want["supplyScan"]["repeatedSupplyTags"])
            or [(r["seq"], r["document"]) for r in after["rosters"]]
            != [(r["seq"], r["document"]) for r in want["rosters"]]
            or report.verdict().value != want["verdict"]
        )
        self.assertTrue(caught, "the mutation survived %s" % vector_id)

    def test_one_domain_for_the_tag_and_the_commitment(self):
        self.assertCaught("G01", mock.patch.object(
            supply, "OPEN_TAG_DOMAIN", supply.OPEN_COMMIT_DOMAIN))

    def test_the_generation_number_left_out_of_the_commitment(self):
        real = supply.generation_commitment
        self.assertCaught("G06", mock.patch.object(
            supply, "generation_commitment", lambda e, s, g, o, c: real(e, s, 1, o, c)))

    def test_the_generation_number_left_out_of_the_bytes(self):
        def without_g(edition_id, serial_no, generation, opening_commit, closing_tag):
            return hashlib.sha256(
                supply.GENERATION_DOMAIN + supply.lp(edition_id.encode("ascii"), "editionId")
                + supply.u64(serial_no, "serialNo") + opening_commit + closing_tag).digest()
        self.assertCaught("X16", mock.patch.object(supply, "generation_commitment", without_g))

    def test_the_slot_path_not_held_to_the_root(self):
        self.assertCaught("X18", mock.patch.object(supply, "verify_inclusion", lambda *a: True))

    def test_the_slot_index_one_off(self):
        real = commitment_document.SupplyRosterDocument.slot_index

        def shifted(self, edition_id, serial_no):
            index = real(self, edition_id, serial_no)
            return None if index is None else index + 1
        self.assertCaught("G01", mock.patch.object(
            commitment_document.SupplyRosterDocument, "slot_index", shifted))

    def test_the_opening_tag_not_compared_with_the_secret(self):
        published = [e for e in _elements("X04") if e["seq"] == 9][0]["supplyTag"]
        self.assertCaught("X04", mock.patch.object(
            supply, "opening_tag", lambda secret: bytes.fromhex(published)))

    def test_no_question_of_superseded_before_issue(self):
        real = supply._evaluate

        def without_supersessions(document, ctx):
            # No supersession is ever found: question 9 cannot fail.
            ctx.scan.supersessions_by_tag.clear()
            return real(document, ctx)
        self.assertCaught("X17", mock.patch.object(supply, "_evaluate", without_supersessions))

    def test_a_scan_that_asks_completeness_before_repeats(self):
        real = supply._evaluate

        def repeats_after_completeness(document, ctx):
            if not ctx.scan.complete:
                ctx.scan.tags.clear()
            return real(document, ctx)
        self.assertCaught("X25b", mock.patch.object(supply, "_evaluate", repeats_after_completeness))

    def test_a_whole_run_that_forgets_the_fragment(self):
        real = supply._build_run

        def whole_if_every_element_counts(*args):
            run = real(*args)
            run.whole = all(run.counts)
            return run
        self.assertCaught("X26", mock.patch.object(supply, "_build_run", whole_if_every_element_counts))

    def test_a_tag_read_off_an_entry_whose_hash_does_not_reproduce(self):
        real = supply._build_run

        def counts_the_supported(entries, classes, verdict, reproduced, origin):
            return real(entries, classes, verdict, [True] * len(entries), origin)
        self.assertCaught("X27b", mock.patch.object(supply, "_build_run", counts_the_supported))

    def test_one_companion_on_a_whole_ledger_entry(self):
        self.assertCaught("G01", mock.patch.object(supply, "WHOLE_LEDGER_COMPANIONS", 1))

    def test_up_to_twelve_on_any_carrier(self):
        self.assertCaught("X36", mock.patch.object(supply, "ISSUANCE_COMPANIONS", 12))

    def test_no_check_of_a_companion_s_salt(self):
        self.assertCaught("X35", mock.patch.object(supply, "COMPANION_SALT_BYTES", 16))

    def test_no_check_of_a_companion_s_moment(self):
        real = supply._companion_rule

        def without_moments(run, first):
            rows, messages = real(run, first)
            keep = [i for i, r in enumerate(rows) if r["rule"] != supply.COMPANION_PUBLISHED_AT]
            return [rows[i] for i in keep], [messages[i] for i in keep]
        self.assertCaught("X34", mock.patch.object(supply, "_companion_rule", without_moments))

    def test_no_check_of_a_companion_s_members(self):
        real = supply._companion_rule

        def without_members(run, first):
            rows, messages = real(run, first)
            keep = [i for i, r in enumerate(rows) if r["rule"] != supply.COMPANION_MEMBER]
            return [rows[i] for i in keep], [messages[i] for i in keep]
        self.assertCaught("X37", mock.patch.object(supply, "_companion_rule", without_members))

    def test_a_card_code_folded_into_one_spelling(self):
        self.assertCaught("X20h", mock.patch.object(
            commitment_document, "CARD_CODE_RE", re.compile(r"^[A-Za-z0-9-]+\Z")))

    def test_the_roster_row_never_compared_with_the_card_s_record(self):
        self.assertCaught("X20j", mock.patch.object(
            supply, "_roster_record", lambda metadata, leaf, row: ("not compared", [])))

    def test_the_supply_tag_left_out_of_the_preimage(self):
        self.assertCaught("G01", mock.patch.object(chain, "SUPPLY_TAG_VERSIONS", ()))


# ---------------------------------------------------------------------------
# 4. Hostile and resource-heavy inputs end in an outcome
# ---------------------------------------------------------------------------


class _Scratch(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="spec-1-23-")
        self.addCleanup(shutil.rmtree, self.directory, True)

    def copy_case(self, vector_id, keep=None):
        source = _dir(vector_id)
        for name in os.listdir(source):
            if keep is None or name in keep:
                shutil.copy(os.path.join(source, name), self.directory)

    def write(self, name, data):
        with open(os.path.join(self.directory, name), "wb") as handle:
            handle.write(data if isinstance(data, bytes) else data.encode("utf-8"))

    def outcome(self, file_name):
        report = _report(self.directory)
        return report, _evidence(report.supply, file_name)


class TestHostileEvidence(_Scratch):
    def setUp(self):
        super().setUp()
        self.copy_case("G01", keep={"entries.json", "commitment-2.json", "leaf-set-9.json"})
        with open(os.path.join(_dir("G01"), "supply-evidence-9.json"), "rb") as handle:
            self.honest = json.loads(handle.read())

    def test_the_honest_copy_is_not_superseded(self):
        self.write("supply-evidence-9.json", json.dumps(self.honest))
        _report_, row = self.outcome("supply-evidence-9.json")
        self.assertEqual(row["outcome"], "not_superseded")

    def test_each_hostile_document_is_malformed_and_raises_nothing(self):
        cases = {
            "not-utf8": b"\xff\xfe{}",
            "not-json": b"{",
            "an-array": b"[]",
            "version-true": json.dumps(dict(self.honest, supplyEvidenceFormatVersion=True)),
            "version-float": json.dumps(dict(self.honest, supplyEvidenceFormatVersion=1.0)),
            "version-huge": json.dumps(dict(self.honest, supplyEvidenceFormatVersion=2 ** 53)),
            "seq-bool": json.dumps(dict(self.honest, issuanceSeq=True)),
            "seq-zero": json.dumps(dict(self.honest, rosterSeq=0)),
            "secret-prefixed": json.dumps(dict(self.honest, openingSecret="sha256:" + "0" * 64)),
            "path-not-list": json.dumps(dict(self.honest, slotAuditPath="00" * 32)),
            "predecessor-extra": json.dumps(dict(self.honest, predecessors=[
                {"supersessionSeq": 4, "openingCommitment": "00" * 32, "kind": "x"}])),
            "predecessor-dup": '{"closingTag":"%s","issuanceSeq":9,"openingSecret":"%s",'
                               '"predecessors":[{"supersessionSeq":4,"supersessionSeq":4,'
                               '"openingCommitment":"%s"}],"rosterSeq":2,"slotAuditPath":[],'
                               '"supplyEvidenceFormatVersion":1}'
                               % ("00" * 32, "00" * 32, "00" * 32),
            "version-dup": '{"supplyEvidenceFormatVersion":2,"supplyEvidenceFormatVersion":1}',
        }
        for label, data in cases.items():
            with self.subTest(case=label):
                name = "supply-evidence-%s.json" % label
                self.write(name, data)
                _report_, row = self.outcome(name)
                os.remove(os.path.join(self.directory, name))
                self.assertEqual(row["outcome"], "malformed")
                self.assertIsNone(row["issuanceSeq"])

    def test_one_that_nests_too_deep_is_unread_and_not_malformed(self):
        """§9.8 (1.29). Until then it was malformed."""
        self.write("supply-evidence-deep.json", b"[" * 100000 + b"]" * 100000)
        report, row = self.outcome("supply-evidence-deep.json")
        self.assertEqual((row["outcome"], row["issuanceSeq"]), ("incomplete", None))
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])

    def test_a_long_audit_path_and_many_predecessors_end_in_failed(self):
        long_path = dict(self.honest, slotAuditPath=["ab" * 32] * 20000)
        self.write("supply-evidence-path.json", json.dumps(long_path))
        _report_, row = self.outcome("supply-evidence-path.json")
        self.assertEqual((row["outcome"], row["reason"]), ("failed", "slot-commitment"))

    def test_predecessors_that_name_entries_not_in_the_run_are_unavailable(self):
        many = dict(self.honest, predecessors=[
            {"supersessionSeq": 10 ** 6 + n, "openingCommitment": "00" * 32} for n in range(500)])
        self.write("supply-evidence-many.json", json.dumps(many))
        _report_, row = self.outcome("supply-evidence-many.json")
        self.assertEqual(row["outcome"], "unavailable")

    def test_evidence_with_no_run_is_availability_never_a_pass(self):
        os.remove(os.path.join(self.directory, "entries.json"))
        self.write("supply-evidence-9.json", json.dumps(self.honest))
        report = _report(self.directory)
        self.assertEqual(report.conformance["C17"].status, Status.NOT_EXERCISED)
        self.assertTrue(report.of_kind(Kind.AVAILABILITY))


class TestHostileRosterDocuments(unittest.TestCase):
    """Section 6.2q's document rules, one at a time, against an entry whose slot is
    the hostile document's own digest — so each is asked past step 2."""

    @staticmethod
    def _bind(document):
        raw = document if isinstance(document, bytes) else document.encode("utf-8")
        element = dict(_elements("G01")[1], merkleRoot=hashlib.sha256(raw).hexdigest())
        return commitment_document.verify_commitment_document(parse_entry(element), raw, "d")

    def _honest(self):
        with open(os.path.join(_dir("G01"), "commitment-2.json"), "rb") as handle:
            return handle.read().decode("ascii")

    def test_the_honest_document_binds(self):
        self.assertEqual(self._bind(self._honest()).section_6_2f_outcome, "bound")

    def test_each_hostile_document_is_malformed(self):
        honest = self._honest()
        cases = {
            "member named twice, nested": honest.replace(
                '"cardCode":"VEC-E1",', '"cardCode":"VEC-E1","cardCode":"VEC-E1",'),
            "fullwidth card code": honest.replace("VEC-E1", "VEC-\\uff25" + "1"),
            "a space in the slug": honest.replace("vector-series", "vector series", 1),
            "unprefixed hash": honest.replace("sha256:a181", "a181", 1),
            "upper-case uuid": honest.replace("00e1-4a00", "00E1-4A00", 1),
            "cap zero": honest.replace('"editionCap":3', '"editionCap":0'),
            "cap a float": honest.replace('"editionCap":3', '"editionCap":3.0'),
            "no editions": honest.split('"editions":')[0] + '"editions":[],"slotCount":5,'
                           '"slotRoot":"' + "0" * 64 + '"}',
            "an undefined member": honest.replace('"slotCount"', '"note":"x","slotCount"'),
            "whitespace": honest.replace(",", ", ", 1),
        }
        for label, document in cases.items():
            with self.subTest(case=label):
                self.assertEqual(self._bind(document).section_6_2f_outcome, "malformed")

    def test_a_restated_document_is_failed_and_a_version_2_unsupported(self):
        honest = self._honest()
        element = _elements("G01")[1]
        result = commitment_document.verify_commitment_document(
            parse_entry(element), honest.replace("VEC-E1", "VEC-E9").encode(), "d")
        self.assertEqual(result.section_6_2f_outcome, "failed")
        self.assertEqual(self._bind(honest.replace('"documentVersion":1',
                                                   '"documentVersion":2')).section_6_2f_outcome,
                         "unsupported")


class TestHostileEntries(unittest.TestCase):
    def test_a_supply_tag_of_any_other_form_is_malformed(self):
        for tag in ("ab" * 31, "ab" * 33, "AB" * 32, "sha256:" + "ab" * 32, None, 7):
            with self.subTest(tag=tag):
                with self.assertRaises(EntryError):
                    parse_entry(dict(_elements("G01")[8], supplyTag=tag))

    def test_a_supply_tag_below_format_6_is_not_read(self):
        element = dict(_elements("G01")[0], supplyTag="not even hex")
        entry = parse_entry(element)
        self.assertIsNone(entry.supply_tag)
        self.assertEqual(entry_hash(entry), element["entryHash"])

    def test_a_cover_and_a_supersession_are_one_shape(self):
        four, ten = parse_entry(_elements("G01")[3]), parse_entry(_elements("G01")[9])
        for entry in (four, ten):
            self.assertEqual(classify_entry(entry).kind, SUPPORTED)
            self.assertEqual(entry.undefined_members, ())
        self.assertEqual(len(entry_preimage(four)), len(entry_preimage(ten)))


# ---------------------------------------------------------------------------
# 5. What a result does not say
# ---------------------------------------------------------------------------


class TestWhatAResultDoesNotSay(unittest.TestCase):
    FORBIDDEN = re.compile(r"\b(owned|owner|is held|current holder|active)\b", re.I)

    def test_no_supply_sentence_speaks_of_holding_and_no_head_is_witnessed(self):
        for vector in VECTORS:
            with self.subTest(vector=vector["id"]):
                report = _report(_dir(vector["id"]))
                self.assertEqual(report.supply["head"]["status"], "supplied")
                for finding in report.findings:
                    if "SUPPLY" not in finding.message:
                        continue
                    self.assertIsNone(self.FORBIDDEN.search(finding.message), finding.message)
                    self.assertNotRegex(finding.message, r"(?<!never ')witnessed")

    def test_c16_and_c17_never_read_as_checked_on_what_they_did_not_do(self):
        expect = {
            "G01": (Status.CHECKED, Status.CHECKED),
            "G03": (Status.CHECKED, Status.NOT_EXERCISED),   # no evidence
            "X06": (Status.FAILED, Status.FAILED),
            "X25": (Status.NOT_EXERCISED, Status.NOT_EXERCISED),   # issued only
            "X28d": (Status.CHECKED, Status.NOT_EXERCISED),  # capability only
            "X29g": (Status.NOT_EXERCISED, Status.NOT_EXERCISED),  # no format-6 entry
            "X33": (Status.FAILED, Status.CHECKED),
        }
        for vector_id, (c16, c17) in expect.items():
            with self.subTest(vector=vector_id):
                report = _report(_dir(vector_id))
                self.assertEqual(report.conformance["C16"].status, c16)
                self.assertEqual(report.conformance["C17"].status, c17)

    def test_supersession_entries_are_counted_as_entries_never_as_supersessions(self):
        report = _report(_dir("G09"))
        names = [name for name in report.counters if "card_supersession" in name]
        self.assertEqual(len(names), 1)
        self.assertIn("not supersessions", names[0])
        self.assertFalse(any("supersessions scanned" in name and "not" not in name
                             for name in report.counters))

    def test_a_card_with_no_evidence_is_a_note_not_a_pass(self):
        report = _report(_dir("G03"))
        self.assertEqual(report.verdict().value, "VERIFIED")
        report = _report(_dir("G04"))
        notes = [f.message for f in report.of_kind(Kind.NOTE) if "NOT CHECKED" in f.message]
        self.assertEqual(notes, [])
        report = _report(_dir("G01"))
        open_edition = [f for f in report.of_kind(Kind.NOTE)
                        if "no bound roster of this run names" in f.message]
        self.assertEqual(len(open_edition), 2)   # entries 7 and 13, edition E0

    def test_an_earlier_run_has_no_supply_section(self):
        code, report = _cli(os.path.join(ROOT, "fixtures", "dev-chain"))
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        self.assertNotIn("supply", report)
        self.assertEqual(report["conformance"]["C16"]["status"], "not exercised")

    def test_the_eighteenth_limit_is_printed(self):
        from verifier.report import LIMITS
        eighteen = " ".join(next(t for t in LIMITS if t.startswith("18.")).split())
        for phrase in ("NOT WHO HOLDS IT", "a copy is the same issuance", "SUPPLIED",
                       "not 'not revoked' and not 'not released'"):
            self.assertIn(phrase, eighteen)


class TestAProofIsBoundWithoutAWholeChain(_Scratch):
    """Section 6.2s question 6: a proof is bound to Z when steps 1-5 and step 6's
    comparison hold; whether the chain verifies is question 11's. G07 cut to a
    fragment: the proof is unbound for C4, and still the card's leaf here."""

    def test_the_fragment_reads_issued(self):
        self.copy_case("G07")
        path = os.path.join(self.directory, "entries.json")
        with open(path) as handle:
            document = json.load(handle)
        document["entries"] = document["entries"][1:]
        document["count"] = len(document["entries"])
        self.write("entries.json", json.dumps(document))
        report = _report(self.directory)
        row = _evidence(report.supply, "supply-evidence-9.json")
        self.assertEqual(row["outcome"], "issued")
        self.assertNotEqual(report.conformance["C4"].status, Status.CHECKED)


class TestTheWalkAsksForNoLeafSetOfASupersession(unittest.TestCase):
    def test_leafless_seqs(self):
        with io.open(os.path.join(_dir("G01"), "entries.json"), encoding="ascii") as handle:
            parsed = json.load(handle)
        leafless = leafless_seqs(parsed)
        self.assertIn(2, leafless)
        for element in parsed["entries"]:
            if element["entryType"] == CARD_SUPERSESSION:
                self.assertIn(element["seq"], leafless)
            if element["entryType"] == CARD_ISSUANCE:
                self.assertNotIn(element["seq"], leafless)



# ---------------------------------------------------------------------------
# 6. A roster row against the card's own record, by every route
#    (found by review; section 6.2q)
# ---------------------------------------------------------------------------

X20J = "X20j"
E2 = "1a2b3c4d-00e2-4a00-8000-00000000000a"
X20J_ROW_HASH = "sha256:ea1f9f2e84cf9ed1f3b4a6907025c42d3fe5fa58da1e61fae132aa30d3dd1b67"
Y_CASES = {case["id"]: case for case in MANIFEST["rosterRecordComparisons"]}


def _cli_args(args):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = main(list(args) + ["--json"])
    return code, json.loads(buffer.getvalue())


def _record_findings(report_json):
    return [f["message"] for f in report_json["findings"]
            if f["kind"] == "integrity" and "SUPPLY ROSTER RECORD" in f["message"]]


def _integrity(report_json):
    return [f["message"] for f in report_json["findings"] if f["kind"] == "integrity"]


def _rehash(elements, start, directory=None):
    """Re-link a run from ``start`` after an element's committed bytes moved: the
    package's own entry hash, because what is under test here is the roster record
    and not the preimage (section 2 holds the preimage by hand). A leaf set in
    ``directory`` names its entry's hash, and follows it."""
    from verifier.canonical_json import scj_bytes

    for index in range(start, len(elements)):
        if index:
            elements[index]["prevEntryHash"] = elements[index - 1]["entryHash"]
        elements[index]["entryHash"] = entry_hash(parse_entry(elements[index]))
        path = os.path.join(directory or "", "leaf-set-%d.json" % elements[index]["seq"])
        if directory and os.path.exists(path):
            with open(path, "rb") as handle:
                leaf_set = json.loads(handle.read())
            leaf_set["entryHash"] = elements[index]["entryHash"]
            with open(path, "wb") as handle:
                handle.write(scj_bytes(leaf_set))


class _RosterRecord(_Scratch):
    """X20j's directory: a roster at entry 2 whose row for edition E2 names card
    code VEC-E3, over the metadata object metadata-3.json, which states VEC-E2."""

    def setUp(self):
        super().setUp()
        self.elsewhere = tempfile.mkdtemp(prefix="spec-1-23-object-")
        self.addCleanup(shutil.rmtree, self.elsewhere, True)

    def case(self, drop=(), row=None):
        self.copy_case(X20J)
        for name in drop:
            os.remove(os.path.join(self.directory, name))
        if row is not None:
            self.restate_row(row)

    def restate_row(self, row):
        from verifier.canonical_json import scj_bytes

        path = os.path.join(self.directory, "commitment-2.json")
        with open(path, "rb") as handle:
            document = json.loads(handle.read())
        document["editions"] = [row if e["editionId"] == row["editionId"] else e
                                for e in document["editions"]]
        document["slotCount"] = sum(e["editionCap"] for e in document["editions"])
        raw = scj_bytes(document)
        self.write("commitment-2.json", raw)
        with open(os.path.join(self.directory, "entries.json")) as handle:
            run = json.load(handle)
        self.assertEqual(run["entries"][1]["entryType"], SUPPLY_ROSTER)
        run["entries"][1]["merkleRoot"] = hashlib.sha256(raw).hexdigest()
        _rehash(run["entries"], 1, self.directory)
        self.write("entries.json", json.dumps(run))

    def object_file(self, payload=None, name="object.json"):
        """The object outside the directory, for --metadata and --metadata-committed."""
        if payload is None:
            with open(os.path.join(_dir(X20J), "metadata-3.json"), "rb") as handle:
                raw = handle.read()
        else:
            raw = json.dumps(payload).encode("ascii")
        path = os.path.join(self.elsewhere, name)
        with open(path, "wb") as handle:
            handle.write(raw)
        return path

    def assertRosterRecordFailure(self, code, report, file_name, differs=("cardCode",),
                                  digest=X20J_ROW_HASH):
        self.assertEqual((code, report["verdict"]), (1, "FAILED"))
        found = _record_findings(report)
        self.assertEqual(len(found), 1, found)
        self.assertIn("%s differs" % ", ".join(differs), found[0])
        self.assertIn("seq 2", found[0])
        self.assertEqual(report["conformance"]["C16"]["status"], "failed")
        self.assertIn(
            {"file": file_name, "rosterSeq": 2, "editionId": E2,
             "metadataContentHash": digest, "rosterRecord": "differs",
             "differs": list(differs)},
            report["supply"]["rosterRecords"])


class TestTheRosterRecordWithoutEvidence(_RosterRecord):
    def test_case_a_the_object_beside_no_evidence(self):
        self.case(drop=["supply-evidence-3.json"])
        code, report = _cli_args(["--dir", self.directory])
        self.assertRosterRecordFailure(code, report, "metadata-3.json")
        # Nothing else was found: the finding is the comparison's.
        self.assertEqual(len(_integrity(report)), 1)

    def test_case_a_is_failed_by_the_new_guard_and_nothing_else(self):
        # Discrimination: without the public comparison the same directory is the
        # VERIFIED R1 reproduced.
        self.case(drop=["supply-evidence-3.json"])
        with mock.patch.object(supply, "_roster_records", lambda *a, **k: ([], [])):
            code, report = _cli_args(["--dir", self.directory])
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))

    def test_case_b_by_metadata(self):
        self.case(drop=["metadata-3.json"])
        code, report = _cli_args(["--dir", self.directory, "--metadata", self.object_file()])
        self.assertRosterRecordFailure(code, report, "object.json")
        # Question 10 is unchanged: --metadata states no card, so the evidence's
        # record is the roster's word, and the run's finding stands beside it.
        row = _evidence(report["supply"], "supply-evidence-3.json")
        self.assertEqual((row["outcome"], row["rosterRecord"]), ("not_superseded", "not compared"))

    def test_case_b_by_metadata_committed(self):
        self.case(drop=["metadata-3.json"])
        code, report = _cli_args(["--dir", self.directory, "--metadata-committed",
                                  self.object_file(), X20J_ROW_HASH])
        self.assertRosterRecordFailure(code, report, "object.json")
        self.assertEqual(report["conformance"]["C6"]["status"], "checked")

    def test_case_b_the_stated_value_does_not_decide_the_comparison(self):
        # The object is recomputed (C6) and its own hash opens the row, whatever
        # value the operator named for it; the pairing's mismatch is C6's own.
        self.case(drop=["metadata-3.json"])
        code, report = _cli_args(["--dir", self.directory, "--metadata-committed",
                                  self.object_file(), "sha256:" + "0" * 64])
        self.assertEqual(report["conformance"]["C6"]["status"], "failed")
        self.assertEqual(len(_record_findings(report)), 1)
        self.assertEqual(report["verdict"], "FAILED")

    def test_case_c_another_file_name_in_the_directory(self):
        self.case(drop=["metadata-3.json"])
        self.write("card.json", open(self.object_file(), "rb").read())
        code, report = _cli_args(["--dir", self.directory])
        self.assertRosterRecordFailure(code, report, "card.json")

    def test_case_e_an_object_that_opens_no_row_is_compared_with_nothing(self):
        self.case(drop=["supply-evidence-3.json", "metadata-3.json"])
        code, report = _cli_args(["--dir", self.directory, "--metadata",
                                  self.object_file(Y_CASES["Y03"]["object"])])
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        self.assertEqual(report["supply"]["rosterRecords"], [])
        self.assertEqual(_integrity(report), [])

    def test_case_f_once_where_question_10_made_it_the_evidence_s_conflict(self):
        for extra in ([], ["--metadata", self.object_file()]):
            with self.subTest(extra=extra):
                self.case()
                code, report = _cli_args(["--dir", self.directory] + extra)
                self.assertEqual((code, report["verdict"]), (1, "FAILED"))
                self.assertEqual(_record_findings(report), [])
                self.assertEqual(len(_integrity(report)), 1)
                row = _evidence(report["supply"], "supply-evidence-3.json")
                self.assertEqual((row["outcome"], row["reason"]), ("conflict", "roster-record"))
                self.assertEqual(report["conformance"]["C16"]["status"], "checked")
                self.assertEqual(report["conformance"]["C17"]["status"], "failed")
                self.assertEqual(len(report["supply"]["rosterRecords"]), 1 + bool(extra))

    def test_case_f_two_copies_are_one_finding(self):
        self.case(drop=["supply-evidence-3.json"])
        code, report = _cli_args(["--dir", self.directory, "--metadata", self.object_file()])
        self.assertRosterRecordFailure(code, report, "object.json")
        self.assertEqual(len(report["supply"]["rosterRecords"]), 2)


class TestTheSixRosterRecordComparisonsAtRuntime(_RosterRecord):
    """Section 13.28's Y01-Y06, each row restated into X20j's roster and each object
    handed to the CLI with no evidence: the comparison of section 6.2q, made by the
    runtime and not by its helper."""

    def test_y01_to_y06(self):
        self.assertEqual(sorted(Y_CASES), ["Y01", "Y02", "Y03", "Y04", "Y05", "Y06"])
        for case_id, case in sorted(Y_CASES.items()):
            with self.subTest(case=case_id):
                drop = ["supply-evidence-3.json", "metadata-3.json"]
                if case["rosterRow"]["metadataContentHash"] != X20J_ROW_HASH:
                    # Y06's row states another hash than entry 3's leaf; the leaf is
                    # not shown, so rule 4 has nothing to say and the record is alone.
                    drop.append("leaf-set-3.json")
                self.setUp()
                self.case(drop=drop, row=case["rosterRow"])
                code, report = _cli_args(["--dir", self.directory, "--metadata",
                                          self.object_file(case["object"])])
                records = report["supply"]["rosterRecords"]
                if case["expect"] == "not compared":
                    self.assertEqual(records, [])
                    self.assertEqual(_integrity(report), [])
                    continue
                self.assertEqual([(r["rosterRecord"], r["differs"]) for r in records],
                                 [(case["expect"], case["differs"])])
                if case["expect"] == "agrees":
                    self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
                    self.assertEqual(_integrity(report), [])
                else:
                    self.assertRosterRecordFailure(
                        code, report, "object.json", tuple(case["differs"]),
                        case["rosterRow"]["metadataContentHash"])
                    self.assertEqual(len(_integrity(report)), 1)

    def test_case_d_an_agreeing_row_with_its_evidence_stays_verified(self):
        self.case(row=dict(Y_CASES["Y01"]["rosterRow"]))
        code, report = _cli_args(["--dir", self.directory])
        self.assertEqual((code, report["verdict"]), (0, "VERIFIED"))
        row = _evidence(report["supply"], "supply-evidence-3.json")
        self.assertEqual((row["outcome"], row["rosterRecord"]), ("not_superseded", "agrees"))
        self.assertEqual(report["conformance"]["C16"]["status"], "checked")
        self.assertEqual([r["rosterRecord"] for r in report["supply"]["rosterRecords"]],
                         ["agrees"])


# ---------------------------------------------------------------------------
# 7. C16 is decided on the run, never on the evidence beside it
#    (found by review; section 12)
# ---------------------------------------------------------------------------


class TestC16IsDecidedOnTheRunAlone(_Scratch):
    def legacy(self, evidence=None):
        for name in os.listdir(os.path.join(ROOT, "fixtures", "dev-chain")):
            source = os.path.join(ROOT, "fixtures", "dev-chain", name)
            if os.path.isfile(source):
                shutil.copy(source, self.directory)
        if evidence is not None:
            self.write("supply-evidence-x.json", evidence)
        return _report(self.directory)

    def test_a_legacy_run_alone(self):
        report = self.legacy()
        self.assertEqual(report.verdict().value, "VERIFIED")
        self.assertEqual(report.conformance["C16"].status, Status.NOT_EXERCISED)
        self.assertEqual(report.conformance["C17"].status, Status.NOT_EXERCISED)

    def test_the_same_legacy_run_beside_evidence(self):
        report = self.legacy('{"supplyEvidenceFormatVersion":2}')
        self.assertEqual(report.conformance["C16"].status, Status.NOT_EXERCISED)
        self.assertIn("no entry at format 6", report.conformance["C16"].detail)
        self.assertEqual(report.conformance["C17"].status, Status.NOT_EXERCISED)
        self.assertEqual(report.verdict().value, "INCOMPLETE")   # as before: not moved
        self.assertFalse(any("supply scan COMPLETE" in name for name in report.counters))
        self.assertEqual(len(report.supply["evidence"]), 1)

    def test_format_6_runs_keep_their_readings(self):
        expect = {
            "G01": (Status.CHECKED, Status.CHECKED),          # a valid format-6 run
            "X28d": (Status.CHECKED, Status.NOT_EXERCISED),   # evidence that says nothing
            "X25": (Status.NOT_EXERCISED, Status.NOT_EXERCISED),  # issued only
            "X26": (Status.NOT_EXERCISED, Status.NOT_EXERCISED),  # a supplied fragment
        }
        for vector_id, (c16, c17) in expect.items():
            with self.subTest(vector=vector_id):
                report = _report(_dir(vector_id))
                self.assertEqual(report.conformance["C16"].status, c16)
                self.assertEqual(report.conformance["C17"].status, c17)
                self.assertEqual(report.verdict().value, BY_ID[vector_id]["expect"]["verdict"])


# ---------------------------------------------------------------------------
# 8. Rule 2 holds a card first named in a repeated edition's row
#    (found by review; section 6.2t rule 2)
# ---------------------------------------------------------------------------


class TestRule2AfterARepeatedEdition(_RosterRecord):
    E1 = "1a2b3c4d-00e1-4a00-8000-00000000000a"
    E3 = "1a2b3c4d-00e3-4a00-8000-00000000000a"

    def row(self, edition_id, card_code, digest):
        return {"artworkContentHash": "sha256:" + "a" * 64, "cardCode": card_code,
                "editionCap": 1, "editionId": edition_id,
                "metadataContentHash": "sha256:" + digest, "seriesSlug": "vector-series"}

    def append_rosters(self, *rows):
        from verifier.canonical_json import scj_bytes

        with open(os.path.join(self.directory, "entries.json")) as handle:
            run = json.load(handle)
        for offset, row in enumerate(rows):
            raw = scj_bytes({"commitment": "supply_roster", "documentVersion": 1,
                             "editions": [row], "slotCount": 1, "slotRoot": "b" * 64})
            element = dict(run["entries"][1])
            element["seq"] = run["entries"][-1]["seq"] + 1
            element["publishedAt"] = run["entries"][-1]["publishedAt"] + 1000
            element["salt"] = hashlib.sha256(b"rule-2 %d" % offset).hexdigest()
            element["merkleRoot"] = hashlib.sha256(raw).hexdigest()
            run["entries"].append(element)
            self.write("commitment-%d.json" % element["seq"], raw)
            _rehash(run["entries"], len(run["entries"]) - 1)
        run["count"] = len(run["entries"])
        self.write("entries.json", json.dumps(run))

    def scan(self):
        return _report(self.directory).supply["supplyScan"]

    def test_a_card_first_named_under_a_repeated_edition(self):
        # Roster 2 names E1 (VEC-E1); roster 7 names E1 again, as card VEC-E9;
        # roster 8 names VEC-E9 under E3. The edition finding is roster 7's, and
        # the card is under two editionIds: roster 8's finding, naming roster 7.
        self.case(drop=["supply-evidence-3.json", "supply-evidence-5.json", "metadata-3.json"])
        self.append_rosters(self.row(self.E1, "VEC-E9", "1" * 64),
                            self.row(self.E3, "VEC-E9", "2" * 64))
        scan = self.scan()
        self.assertEqual(scan["editionsRosteredMoreThanOnce"],
                         [{"editionId": self.E1, "rosterSeqs": [2, 7]}])
        self.assertEqual(scan["cardsRosteredMoreThanOnce"],
                         [{"seriesSlug": "vector-series", "cardCode": "VEC-E9",
                           "rosterSeqs": [7, 8]}])
        self.assertEqual(scan["metadataRosteredMoreThanOnce"], [])

    def test_a_metadata_hash_first_stated_under_a_repeated_edition(self):
        self.case(drop=["supply-evidence-3.json", "supply-evidence-5.json", "metadata-3.json"])
        self.append_rosters(self.row(self.E1, "VEC-E8", "3" * 64),
                            self.row(self.E3, "VEC-E9", "3" * 64))
        scan = self.scan()
        self.assertEqual(scan["metadataRosteredMoreThanOnce"],
                         [{"metadataContentHash": "sha256:" + "3" * 64, "rosterSeqs": [7, 8]}])
        self.assertEqual(scan["cardsRosteredMoreThanOnce"], [])

    def test_the_repeated_edition_s_own_restatement_is_still_one_finding(self):
        # Section 6.2t rule 2: an edition named twice states its card and hash
        # twice for the one edition, and that is one finding, the first.
        self.case(drop=["supply-evidence-3.json", "supply-evidence-5.json", "metadata-3.json"])
        self.append_rosters(self.row(self.E1, "VEC-E9", "1" * 64))
        scan = self.scan()
        self.assertEqual(len(scan["editionsRosteredMoreThanOnce"]), 1)
        self.assertEqual(scan["cardsRosteredMoreThanOnce"], [])
        self.assertEqual(scan["metadataRosteredMoreThanOnce"], [])


if __name__ == "__main__":
    unittest.main()
