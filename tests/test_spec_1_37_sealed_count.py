# -*- coding: utf-8 -*-
"""SPEC 1.37 — the close that states no count (§6.2h, §6.2y, §9.7, §13.37).

Every vector of ``fixtures/spec-1.37/``, held to its ``MANIFEST.json``; then what a
directory cannot show: each rule of a version-2 document one at a time, a close's set
never requested, a bad set beside a close whose document did not bind, and that two
closes of different sizes read the same in every sentence. No expected value here comes
from the code under test.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from verifier import __main__ as cli  # noqa: E402
from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set_pages as pages  # noqa: E402
from verifier import fetch  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.chain import SUPPORTED, entry_hash, parse_entries, verify_chain  # noqa: E402
from verifier.entry_set import empty_entry_set_hash  # noqa: E402
from verifier.fetch import load_from_directory, load_from_https  # noqa: E402
from verifier.report import CONFORMANCE_ITEMS, EXIT_CODES, LIMITS, SPEC_VERSION, Kind, Status, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "fixtures", "spec-1.37")
ORIGIN = "https://example.test"

#: The report's words, as approved: written out here, and never imported.
SENTENCE = (
    "The number of online entries was not shown. Scorch locked it in, and nothing published "
    "lets you check it."
)


def _read(*parts) -> bytes:
    with open(os.path.join(ROOT, *parts), "rb") as handle:
        return handle.read()


def _text(name: str) -> str:
    return _read(name).decode("utf-8")


MANIFEST = json.loads(_read("fixtures", "spec-1.37", "MANIFEST.json").decode("utf-8"))
BY_ID = {vector["id"]: vector for vector in MANIFEST["vectors"]}
SETS = {row["id"]: row for row in MANIFEST["sealedEntrySets"]["sets"]}


def section_13_37() -> str:
    return _text("SPEC.md").split("### 13.37 ", 1)[1]


def folder(vector_id: str) -> str:
    return os.path.join(VECTORS, BY_ID[vector_id]["dir"])


class Run:
    """One directory: the whole report, and each document's and set's own result."""

    def __init__(self, vector_id: str):
        self.expect = BY_ID[vector_id]["expect"]
        self.artifacts = load_from_directory(folder(vector_id))
        self.report = verify_artifacts(self.artifacts)
        self.entries, _refused, _notes = parse_entries(
            self.artifacts.entries.parsed, self.artifacts.entries.origin
        )
        self.chain = verify_chain(self.entries)
        offered = {d.seq: d.raw for d in self.artifacts.commitments}
        walks = dict(self.artifacts.entry_sets)
        self.documents, self.sets = {}, {}
        for entry in self.entries[1:]:
            self.documents[entry.seq] = commitments.verify_commitment_document(
                entry, offered.get(entry.seq), "x"
            )
            if entry.entry_type in pages.ENTRY_SET_COMMITMENTS:
                self.sets[entry.seq] = pages.verify_entry_set(
                    entry, walks.pop(entry.seq, None), self.documents[entry.seq], "x"
                )


_RUNS = {}


def run(vector_id: str) -> Run:
    if vector_id not in _RUNS:
        _RUNS[vector_id] = Run(vector_id)
    return _RUNS[vector_id]


def said(findings, kind=None) -> str:
    return " ".join(
        " ".join(f.message.split()) for f in findings if kind is None or f.kind is kind
    )


def decisive(findings):
    return [f for f in findings if f.kind is not Kind.NOTE]


# ---------------------------------------------------------------------------
# The vectors are §13.37's, and rebuilt from it
# ---------------------------------------------------------------------------


class TestTheVectorsAreTheOnesSection13_37Prints(unittest.TestCase):
    def test_every_row_in_order_with_its_verdict(self):
        rows = re.findall(r"^\| \*\*(SC\d\d)\*\* \|.*\| (\w+) \|$", section_13_37(), re.M)
        self.assertEqual(
            rows, [(v["id"], v["expect"]["referenceVerdict"]) for v in MANIFEST["vectors"]]
        )
        self.assertEqual(len(rows), 12)

    def test_the_hashes_it_prints_are_the_manifests(self):
        text = section_13_37()
        for vector in MANIFEST["vectors"]:
            if vector["id"] in ("SC03", "SC04", "SC11", "SC12"):
                continue        # no row of hashes: SC01's, or printed apart
            with self.subTest(vector=vector["id"]):
                third, fourth = vector["expect"]["entries"][2:]
                self.assertIn(
                    "| %s | `%s` | `%s` | `%s` |" % (
                        vector["id"], third["slot"], third["publishedEntryHash"],
                        fourth["publishedEntryHash"]),
                    text,
                )
        for row in SETS.values():
            self.assertIn("| %s | %d | %s |" % (row["id"], row["drawOpenSeq"], row["nonce"]), text)
            self.assertIn("| %d | `%s` |" % (row["length"], row["sealedEntrySetHash"]), text)

    def test_the_script_rebuilds_every_file_and_imports_no_verifier(self):
        script = os.path.join(VECTORS, "generate.py")
        done = subprocess.run(
            [sys.executable, script, "--check"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        self.assertEqual(done.returncode, 0, done.stdout.decode("utf-8", "replace"))
        imports = re.findall(r"^(?:import|from) (\w+)", _read("fixtures", "spec-1.37", "generate.py").decode(), re.M)
        self.assertEqual(sorted(imports), ["hashlib", "json", "os", "struct", "sys", "uuid"])

    def test_every_directory_holds_the_files_the_manifest_lists(self):
        for vector in MANIFEST["vectors"]:
            with self.subTest(vector=vector["id"]):
                held = {
                    name: hashlib.sha256(_read("fixtures", "spec-1.37", vector["dir"], name)).hexdigest()
                    for name in os.listdir(folder(vector["id"]))
                }
                self.assertEqual(held, vector["files"])

    def test_the_parts_it_takes_from_13_19_are_byte_for_byte(self):
        for mine, theirs, names in (
            ("SC01", "p01-sealed-close-honest-snapshot",
             ("commitment-2.json", "commitment-4.json", "entry-set-4-1.json", "entry-set-4-2.json")),
            ("SC02", "p02-sealed-empty-close", ("commitment-2.json", "commitment-4.json", "entry-set-4-1.json")),
            ("SC11", "p09-close-set-offered-sealed-identifiers", ("entry-set-3-1.json",)),
        ):
            for name in names:
                with self.subTest(vector=mine, name=name):
                    self.assertEqual(
                        _read("fixtures", "spec-1.37", BY_ID[mine]["dir"], name),
                        _read("fixtures", "spec-1.14", theirs, name),
                    )
            if mine == "SC11":
                continue
            ours = json.loads(_read("fixtures", "spec-1.37", BY_ID[mine]["dir"], "entries.json"))["entries"]
            base = json.loads(_read("fixtures", "spec-1.14", theirs, "entries.json"))["entries"]
            self.assertEqual(ours[:2], base[:2])
            self.assertEqual({k for k in base[2] if base[2][k] != ours[2][k]}, {"merkleRoot", "entryHash"})
            self.assertEqual({k for k in base[3] if base[3][k] != ours[3][k]}, {"prevEntryHash", "entryHash"})

    def test_the_digests_by_hand(self):
        """§6.2y again, in one line, and the same with each input moved."""
        def digest(open_seq, nonce, identifiers):
            preimage = (b"scorch:sealed-entry-set:v1\x03" + open_seq.to_bytes(8, "big") + nonce
                        + len(identifiers).to_bytes(8, "big")
                        + b"".join(b"\x00\x00\x00\x40" + i.encode("ascii") for i in identifiers))
            return len(preimage), "sha256:" + hashlib.sha256(preimage).hexdigest()

        for row in SETS.values():
            with self.subTest(row=row["id"]):
                self.assertEqual(
                    digest(row["drawOpenSeq"], bytes.fromhex(row["closeNonce"]), row["identifiers"]),
                    (row["length"], row["sealedEntrySetHash"]),
                )
                self.assertEqual(row["length"], 75 + 68 * len(row["identifiers"]))
        self.assertEqual(len({row["sealedEntrySetHash"] for row in SETS.values()}), 5)


# ---------------------------------------------------------------------------
# Every vector is what the manifest says
# ---------------------------------------------------------------------------


class TestEveryVector(unittest.TestCase):
    def test_every_entry_reproduces_and_the_chain_is_clean(self):
        for vector_id in BY_ID:
            with self.subTest(vector=vector_id):
                result = run(vector_id)
                self.assertEqual(result.chain.problems, result.expect["chainProblems"])
                for entry, kind, want in zip(result.entries, result.chain.classes, result.expect["entries"]):
                    self.assertEqual(
                        (entry.seq, entry.entry_type, kind, entry_hash(entry), entry.entry_hash, entry.merkle_root),
                        (want["seq"], want["entryType"], SUPPORTED, want["publishedEntryHash"],
                         want["publishedEntryHash"], want["slot"]),
                    )

    def test_every_document_s_outcome_and_whether_the_count_is_said_not_shown(self):
        for vector_id in BY_ID:
            result = run(vector_id)
            for want in result.expect["commitments"]:
                with self.subTest(vector=vector_id, seq=want["seq"]):
                    got = result.documents[want["seq"]]
                    self.assertEqual(got.section_6_2f_outcome.upper(), want["outcome"])
                    kinds = {"BOUND": [], "FAILED": [Kind.INTEGRITY], "MALFORMED": [Kind.INTEGRITY],
                             "UNSUPPORTED": [Kind.CAPABILITY], "UNAVAILABLE": [Kind.AVAILABILITY]}
                    self.assertEqual([f.kind for f in decisive(got.findings)], kinds[want["outcome"]])
                    for member in want.get("refusedMembers", ()):
                        self.assertIn(member, said(decisive(got.findings)))
                    self.assertEqual(SENTENCE in said(got.findings), want.get("countNotShown", False))

    def test_every_set_s_outcome(self):
        for vector_id in BY_ID:
            result = run(vector_id)
            for want in result.expect["entrySets"]:
                with self.subTest(vector=vector_id, seq=want["seq"]):
                    got = result.sets[want["seq"]]
                    self.assertEqual(got.outcome.upper(), want["outcome"])
                    self.assertEqual(got.recomputed is not None, want["outcome"] == "RECOMPUTED")
                    self.assertEqual(bool(decisive(got.findings)), want["outcome"] == "FAILED")

    def test_the_report_and_its_exit_code(self):
        for vector_id in BY_ID:
            result = run(vector_id)
            want = result.expect
            with self.subTest(vector=vector_id):
                for kind in ("integrity", "capability", "availability"):
                    # One defect, one finding.
                    self.assertEqual(len(result.report.of_kind(Kind(kind))), int(want[kind]))
                verdict = Verdict(want["referenceVerdict"])
                self.assertEqual(result.report.verdict(), verdict)
                shown = io.StringIO()
                with contextlib.redirect_stdout(shown):
                    self.assertEqual(main(["--dir", folder(vector_id)]), EXIT_CODES[verdict])
                # The sentence as a reader meets it, its lines joined again.
                printed = " ".join(re.sub(r"\n\s*\| ", " ", shown.getvalue()).split())
                self.assertEqual(
                    printed.count(SENTENCE), sum("countNotShown" in c for c in want["commitments"])
                )

    def test_C11_and_C12_count_them(self):
        for vector_id, c11, c12 in (
            ("SC01", "3 bound", "1 close set(s) sealed"), ("SC05", "1 did not hold", "1 close set(s) sealed"),
            ("SC09", "1 left incomplete", "1 close set(s) sealed"), ("SC11", "3 bound", "1 did not hold"),
        ):
            with self.subTest(vector=vector_id):
                held = run(vector_id).report.conformance
                self.assertIn(c11, held["C11"].detail)
                self.assertIn(c12, held["C12"].detail)
        self.assertIs(run("SC11").report.conformance["C12"].status, Status.FAILED)
        self.assertIs(run("SC01").report.conformance["C12"].status, Status.CHECKED)

    def test_the_1_34_baseline_passed_none_of_them(self):
        baseline = MANIFEST["baseline"]["vectors"]
        self.assertEqual(sorted(baseline), sorted(BY_ID))
        self.assertNotIn("VERIFIED", baseline.values())


# ---------------------------------------------------------------------------
# What the report may say of the number
# ---------------------------------------------------------------------------


class TestNothingIsSaidOfTheNumber(unittest.TestCase):
    def _about_the_close(self, vector_id):
        """Every finding and examined line about the entry at seq 3, hashes and paths taken out."""
        report = run(vector_id).report
        lines = [f.message for f in report.findings] + report.lines
        lines = [" ".join(line.split()) for line in lines]
        lines = [line for line in lines if re.search(r"\bentry 3\b|\bseq 3\b", line)]
        self.assertGreaterEqual(len(lines), 4)
        return [re.sub(r"[0-9a-f]{64}", "<hash>", line).replace(folder(vector_id), "<dir>") for line in lines]

    def test_a_close_of_three_and_a_close_of_none_read_the_same(self):
        self.assertEqual(self._about_the_close("SC01"), self._about_the_close("SC02"))

    def test_no_sentence_about_the_close_gives_or_denies_a_number(self):
        # Of a document that bound: "no entries", "3 digital entries", "empty", "recomputed, and it holds".
        wrong = re.compile(
            r"\b(?:\d+|no|zero) (?:digital |online )?entr(?:y|ies)\b|\bempty\b|entryCount|and it holds", re.I
        )
        for vector_id in ("SC01", "SC02"):
            for line in self._about_the_close(vector_id):
                with self.subTest(vector=vector_id, line=line):
                    # True of the close whatever it holds, and no number of online entries.
                    for other in ("no mail-in entry", "its empty tierStats"):
                        line = line.replace(other, "")
                    self.assertIsNone(wrong.search(line))
        # The positive control: the same words are found beside a close that states its count.
        control = commitments.verify_commitment_document(
            *self._version_1_close(), where="x")
        self.assertIsNotNone(wrong.search(said(control.findings)))
        self.assertNotIn(SENTENCE, said(control.findings))

    def _version_1_close(self):
        artifacts = load_from_directory(
            os.path.join(ROOT, "fixtures", "spec-1.14", "p02-sealed-empty-close"))
        entries, _r, _n = parse_entries(artifacts.entries.parsed, "x")
        (raw,) = [d.raw for d in artifacts.commitments if d.seq == 3]
        return entries[2], raw

    def test_the_digest_is_never_reported_as_recomputed(self):
        for vector_id in ("SC01", "SC02"):
            result = run(vector_id)
            self.assertIn("That digest was NOT recomputed, and cannot be", said(result.documents[3].findings))
            self.assertIn("states one digest and no count", said(result.sets[3].findings))
            self.assertNotIn("empty-set rule", said(result.sets[3].findings))

    def test_the_pages_offered_for_it_are_not_quoted(self):
        (finding,) = decisive(run("SC11").sets[3].findings)
        message = finding.message
        self.assertIn("states neither", message)
        self.assertIsNone(re.search(r"entryCount \d|sha256:", message))
        self.assertNotIn("PUBLISHER OBLIGATION", said(run("SC11").sets[3].findings))

    def test_a_leaf_count_on_a_close_sends_nobody_to_its_document_for_a_number(self):
        """The refusal said where the count was until 1.37: at version 2 it is nowhere."""
        listed = json.loads(_read("fixtures", "spec-1.37", BY_ID["SC01"]["dir"], "entries.json"))
        listed["entries"][2]["leafCount"] = 3
        entries, _refused, _notes = parse_entries(listed, "x")
        (problem,) = [p for p in verify_chain(entries).problems if "leafCount" in str(p)]
        problem = " ".join(str(problem).split())
        self.assertIn("leafCount must be exactly 0, never the entry count", problem)
        self.assertNotIn("in the document", problem)

    def test_the_document_read_has_no_count_to_ask_for(self):
        document = run("SC02").documents[3].document
        self.assertEqual(document.document_version, 2)
        self.assertEqual(document.sealed_entry_set_hash, SETS["SE-none-B"]["sealedEntrySetHash"])
        for name in ("entry_count", "entry_set_hash"):
            self.assertFalse(hasattr(document, name), name)


# ---------------------------------------------------------------------------
# Version 2's rules, one at a time
# ---------------------------------------------------------------------------


HONEST = {"commitment": "draw_digital_close", "documentVersion": 2,
          "sealedEntrySetHash": SETS["SE-three"]["sealedEntrySetHash"]}


def canonical(document) -> bytes:
    return json.dumps(document, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def bind(raw: bytes, seq: int = 3):
    """``raw`` as the committed document of SC01's close, or of its snapshot: the slot is its hash."""
    entry = next(e for e in run("SC01").entries if e.seq == seq)
    fields = dict(entry.__dict__, merkle_root=hashlib.sha256(raw).hexdigest())
    return commitments.verify_commitment_document(type(entry)(**fields), raw, "x")


class TestTheDocumentsRules(unittest.TestCase):
    def test_the_control(self):
        result = bind(canonical(HONEST))
        self.assertEqual(result.section_6_2f_outcome, "bound")
        self.assertEqual(decisive(result.findings), [])

    def test_each_member_left_out_added_or_misspelled_is_malformed(self):
        digest = HONEST["sealedEntrySetHash"]
        cases = {
            "no digest": {k: v for k, v in HONEST.items() if k != "sealedEntrySetHash"},
            "entryCount 0": dict(HONEST, entryCount=0),
            "entryCount null": dict(HONEST, entryCount=None),
            "entrySetHash beside it": dict(HONEST, entrySetHash=digest),
            "the nonce": dict(HONEST, closeNonce="30" * 32),
            "drandRound": dict(HONEST, drandRound=33477412),
            "null": dict(HONEST, sealedEntrySetHash=None),
            "a number": dict(HONEST, sealedEntrySetHash=7),
            "a list": dict(HONEST, sealedEntrySetHash=[digest]),
            "bare hex": dict(HONEST, sealedEntrySetHash=digest[7:]),
            "63 characters": dict(HONEST, sealedEntrySetHash=digest[:-1]),
            "65 characters": dict(HONEST, sealedEntrySetHash=digest + "0"),
            "an upper-case prefix": dict(HONEST, sealedEntrySetHash="SHA256:" + digest[7:]),
            "a line feed after it": dict(HONEST, sealedEntrySetHash=digest + "\n"),
        }
        for name, document in cases.items():
            with self.subTest(case=name):
                result = bind(canonical(document))
                self.assertEqual(result.section_6_2f_outcome, "malformed")
                self.assertEqual([f.kind for f in result.findings], [Kind.INTEGRITY])
                self.assertNotIn(SENTENCE, said(result.findings))

    def test_every_other_spelling_of_the_bytes_is_malformed(self):
        raw = canonical(HONEST)
        for spelled in (raw + b"\n", raw.replace(b",", b", ", 1), b"\xef\xbb\xbf" + raw,
                        raw.replace(b"draw_digital", b"dr\\u0061w_digital"),
                        raw[:-1] + b"," + raw[1:]):
            with self.subTest(raw=spelled[:40]):
                self.assertEqual(bind(spelled).section_6_2f_outcome, "malformed")

    def test_no_empty_set_rule_is_asked(self):
        """§6.2f's step 6 is not asked of it: §6.2g's own empty-set digest, which version 1
        refuses beside any other count, is here 32 bytes like any other."""
        digest = empty_entry_set_hash("draw_digital_close", 2)
        self.assertEqual(bind(canonical(dict(HONEST, sealedEntrySetHash=digest))).outcome, commitments.BOUND)

    def test_version_2_is_a_closes_alone(self):
        self.assertEqual(
            {kind: versions for kind, versions in commitments.DOCUMENT_VERSIONS.items() if versions != (1,)},
            {"draw_digital_close": (1, 2)},
        )
        # Committed in a snapshot's slot, a close's document is malformed by its first member.
        self.assertEqual(bind(canonical(HONEST), seq=4).section_6_2f_outcome, "malformed")

    def test_version_1_is_read_as_before(self):
        artifacts = load_from_directory(os.path.join(ROOT, "fixtures", "spec-1.14", "p01-sealed-close-honest-snapshot"))
        report = verify_artifacts(artifacts)
        self.assertEqual(report.verdict(), Verdict.VERIFIED)
        text = said(report.findings)
        self.assertIn("it commits 3 digital entries of the open at seq 2", text)
        self.assertNotIn(SENTENCE, text)
        # That it is at version 1 is no finding (§6.2h).
        self.assertEqual([f for f in report.findings if f.departs], [])


# ---------------------------------------------------------------------------
# A set offered for it, and the route
# ---------------------------------------------------------------------------


def _page(**changes):
    page = json.loads(_read("fixtures", "spec-1.37", BY_ID["SC11"]["dir"], "entry-set-3-1.json"))
    page.update(changes)
    return page


class TestASetOfferedForIt(unittest.TestCase):
    def _judge(self, page, document=None):
        result = run("SC01")
        (entry,) = [e for e in result.entries if e.seq == 3]
        walk = load_walk(page)
        return pages.verify_entry_set(entry, walk, document or result.documents[3], "x")

    def test_any_page_fails_whatever_it_states(self):
        digest = HONEST["sealedEntrySetHash"]
        empty = empty_entry_set_hash("draw_digital_close", 2)
        for name, page in (
            ("the true identifiers", _page()),
            ("the document's own digest", _page(entrySetHash=digest)),
            ("no identifiers", _page(entryCount=0, entries=[], entrySetHash=empty)),
        ):
            with self.subTest(case=name):
                result = self._judge(page)
                self.assertEqual(result.outcome, pages.FAILED)
                (finding,) = decisive(result.findings)
                self.assertIs(finding.kind, Kind.INTEGRITY)
                self.assertIn("states neither", finding.message)
                self.assertIsNone(result.recomputed)

    def test_beside_a_document_that_did_not_bind_it_is_not_compared(self):
        """§9.7's step 2 comes before its step 3: with no bound document there is nothing
        to hold the pages to, and C11's finding is the one that counts."""
        for vector_id, outcome in (("SC03", pages.UNAVAILABLE), ("SC05", pages.INCOMPLETE),
                                   ("SC09", pages.INCOMPLETE)):
            with self.subTest(vector=vector_id):
                result = self._judge(_page(), run(vector_id).documents[3])
                self.assertEqual(result.outcome, outcome)
                self.assertEqual([f for f in result.findings if f.kind is Kind.INTEGRITY], [])


class Offer:
    """SC11 in one folder, whose pages for the close are written over for each offer, so that
    nothing printed can differ by the folder's name, folded or escaped as it may be."""

    def __init__(self, test):
        self.directory = tempfile.mkdtemp()
        test.addCleanup(shutil.rmtree, self.directory)
        for name in os.listdir(folder("SC11")):
            shutil.copy(os.path.join(folder("SC11"), name), self.directory)

    def put(self, offer):
        """``offer``: each page by its number, as an object, or as the bytes of its file."""
        for name in os.listdir(self.directory):
            if name.startswith("entry-set-3-"):
                os.remove(os.path.join(self.directory, name))
        for number, page in offer.items():
            raw = page if isinstance(page, bytes) else json.dumps(page).encode("ascii")
            with open(os.path.join(self.directory, "entry-set-3-%d.json" % number), "wb") as handle:
                handle.write(raw)
        return self.directory

    def printed(self, offer):
        out = []
        for options in ([], ["--json"]):
            shown = io.StringIO()
            with contextlib.redirect_stdout(shown):
                code = main(["--dir", self.put(offer)] + options)
            out.append((code, shown.getvalue()))
        return out


def load_walk(page):
    with tempfile.TemporaryDirectory() as directory:
        shutil.copy(os.path.join(folder("SC11"), "entries.json"), directory)
        with open(os.path.join(directory, "entry-set-3-1.json"), "wb") as handle:
            handle.write(json.dumps(page).encode("ascii"))
        return dict(load_from_directory(directory).entry_sets)[3]


def cut(identifiers, limit, **changes):
    """An honest walk over ``identifiers``, ``limit`` to a page, by page number."""
    found = {}
    for number, start in enumerate(range(0, max(1, len(identifiers)), limit), start=1):
        held = identifiers[start:start + limit]
        more = len(identifiers) > start + limit
        found[number] = _page(**dict({
            "entryCount": len(identifiers), "limit": limit, "entries": held,
            "after": identifiers[start - 1] if start else None,
            "nextAfter": held[-1] if more else None}, **changes))
    return found


class TestTheWholeReportSaysNothingOfAnOfferedCount(unittest.TestCase):
    """The line on what was examined once gave the page's count, the walk's findings did, and
    the notes on pages it did not reach told where it had stopped. So the whole output is asked,
    text and JSON, and not one finding: whatever a page says of its number, each run prints the
    same."""

    def setUp(self):
        self.offer = Offer(self)

    def test_every_offer_prints_the_same(self):
        three = _page()["entries"]
        two = three[:2]
        honest = self.offer.printed({1: _page()})
        self.assertEqual([code for code, _text in honest], [EXIT_CODES[Verdict.FAILED]] * 2)
        self.assertEqual(" ".join(honest[0][1].split()).count("neither: the"), 1)
        other_version, broken = _page(documentVersion=2), b"{"
        for name, offer in {
            "none at all": cut([], 500),
            "two, and no more": cut(two, 500),
            "cut short": {1: _page(entries=two)},
            "more than it states": {1: _page(entryCount=1)},
            "a count past what is walked": {1: _page(entryCount=10 ** 9)},
            "out of order": {1: _page(entries=three[::-1])},
            "the page of another entry": {1: _page(seq=4)},
            "a second page not held": {1: cut(three, 2)[1]},
            "a second page that is another set's": {1: cut(three, 2)[1], 2: cut(three, 2, entryCount=7)[2]},
            "two whole pages": cut(three, 2),
            # One identifier to a page: where the walk stops is the count.
            "three pages, and one over": {**cut(three, 1), 4: _page()},
            "two pages, and two over": {**cut(two, 1), 3: _page(), 4: _page()},
            # The first page is not one that reads, and another is.
            "the second page alone": {2: cut(three, 2)[2]},
            "after a page of another version": {1: other_version, 2: _page()},
            "after a page that is not JSON": {1: broken, 2: cut(two, 1)[2]},
            "last of three": {1: broken, 2: other_version, 3: _page()},
        }.items():
            with self.subTest(offer=name):
                self.assertEqual(self.offer.printed(offer), honest)

    def test_where_no_page_reads_the_class_is_kept_and_no_position_told(self):
        three = _page()["entries"]
        seen = []
        for name, page in (
            ("the first identifier", _page(entries=["x"])),
            ("the third", _page(entries=three[:2] + ["x"])),
            ("a count that is text", _page(entryCount="3")),
            ("no members", {}),
            ("not JSON", b"{"),
        ):
            with self.subTest(page=name):
                seen.append(self.offer.printed({1: page}))
                self.assertEqual(seen[-1], seen[0])
                self.assertEqual(seen[-1][0][0], EXIT_CODES[Verdict.FAILED])
                self.assertNotIn("neither: the", " ".join(seen[-1][0][1].split()))
        # A later version is a limit of this program, and a page not held was not obtained.
        for page in ({1: _page(documentVersion=2)}, {1: _page(documentVersion=2), 3: b"{"}):
            code, text = self.offer.printed(page)[0]
            self.assertEqual(code, EXIT_CODES[Verdict.INCOMPLETE])

    def test_a_close_at_version_1_still_gives_its_count(self):
        """The positive control: there the count is public, and the lines are as they were."""
        source = os.path.join(ROOT, "fixtures", "spec-1.14", "p09-close-set-offered-sealed-identifiers")
        self.assertIn("entry set for seq 3 (3 identifier(s) over 1 page(s)",
                      " ".join(verify_artifacts(load_from_directory(source)).lines))
        with tempfile.TemporaryDirectory() as directory:
            for name in os.listdir(source):
                shutil.copy(os.path.join(source, name), directory)
            shutil.copy(os.path.join(source, "entry-set-3-1.json"),
                        os.path.join(directory, "entry-set-3-2.json"))
            self.assertIn("page 2 of entry 3's entry set was not reached by the walk, which stopped at page 1",
                          said(verify_artifacts(load_from_directory(directory)).findings))


class TestTheShortAnswersSayNothingOfIt(unittest.TestCase):
    """A short report may answer for a code, a place or a random number (1.36). Each is the
    snapshot's to answer, so the giveaway whose close states its count in public and the one
    whose close does not must print the same, and a set offered for the close tells nothing."""

    #: SPEC 1.24's A01 is the same giveaway with its close at version 1, and holds the beacon.
    TWIN = os.path.join(ROOT, "fixtures", "spec-1.24", "a01-ranking-recomputed")
    BEACON = ("--beacon", os.path.join(TWIN, "beacon-33477412.json"))
    ON = "ebfe81f7ec33887ede3201c2f76099c7c2887cdc2d32e02625dae4d69f670cfc"
    OFF = "0192f0a0-9abc-7abc-8def-000000000401"
    QUESTIONS = {
        "nothing": (),
        "a code on the list": ("--entrant-inclusion", "2", ON),
        "a code not on it": ("--entrant-inclusion", "2", OFF),
        "a random number": BEACON,
        "a place": ("--rank-statement", "2", "2", ON) + BEACON,
        "a wrong place": ("--rank-statement", "2", "1", ON) + BEACON,
        "a place with no random number": ("--rank-statement", "2", "1", ON),
        "a code of the close, as if it were the giveaway": ("--entrant-inclusion", "3", ON),
        "everything": ("--entrant-inclusion", "2", ON, "--rank-statement", "2", "2", ON) + BEACON,
    }

    def setUp(self):
        self.served = os.path.join(tempfile.mkdtemp(), "served")
        self.addCleanup(shutil.rmtree, os.path.dirname(self.served))

    def short(self, directory, question):
        """The short report over an origin that serves what ``directory`` holds, its pages for
        the close too, though a run asks an origin for none (:class:`TestTheRoute`). It is read
        from a copy of one name, which the report may print."""
        shutil.rmtree(self.served, ignore_errors=True)
        shutil.copytree(directory, self.served)

        def obtain(*_args, **_kwargs):
            artifacts = load_from_directory(self.served)
            artifacts.beacons = []
            artifacts.description = "origin " + ORIGIN
            return artifacts

        shown = io.StringIO()
        with mock.patch.object(cli, "load_from_https", obtain), contextlib.redirect_stdout(shown):
            code = main(["--base-url", ORIGIN, *question])
        self.assertNotIn("WHAT THIS DOES AND DOES NOT PROVE", shown.getvalue())
        return code, shown.getvalue()

    def test_the_same_whether_the_close_states_its_count_or_not(self):
        for name, question in self.QUESTIONS.items():
            with self.subTest(question=name):
                code, text = self.short(folder("SC01"), question)
                self.assertEqual((code, text), self.short(self.TWIN, question))
                # It was read, and the question has its answer.
                self.assertIn("It read 4 entries", text)
                self.assertEqual("YOUR GIVEAWAY CHECK" in text, bool(question), text)

    def test_the_same_whatever_set_is_offered_for_the_close(self):
        three, offer = _page()["entries"], Offer(self)
        offers = {
            "none at all": cut([], 500),
            "two": cut(three[:2], 500),
            "a count past what is walked": {1: _page(entryCount=10 ** 9)},
            "three pages, and one over": {**cut(three, 1), 4: _page()},
            "the second page alone": {2: cut(three, 2)[2]},
        }
        for name, question in self.QUESTIONS.items():
            honest = self.short(offer.put({1: _page()}), question)
            # A question that names no giveaway is the worse of the two.
            self.assertEqual(honest[0], EXIT_CODES[
                Verdict.USAGE if "3" in question else Verdict.FAILED])
            self.assertIn("What does not add up", honest[1])
            for held, pages_offered in offers.items():
                with self.subTest(question=name, offer=held):
                    self.assertEqual(self.short(offer.put(pages_offered), question), honest)

    def test_a_card_folder_that_holds_such_a_set_is_refused_with_the_same_words(self):
        three, offer, seen = _page()["entries"], Offer(self), []
        for name in os.listdir(offer.directory):
            os.remove(os.path.join(offer.directory, name))
        for pages_offered in ({1: _page()}, cut([], 500), cut(three, 1), {2: cut(three, 2)[2]}, {1: b"{"}):
            seen.append(self.short(folder("SC01"), ("--card", offer.put(pages_offered))))
            self.assertEqual(seen[-1], seen[0])
        self.assertEqual(seen[0][0], EXIT_CODES[Verdict.USAGE])


class TestTheRoute(unittest.TestCase):
    def test_over_https_the_document_is_asked_for_and_the_set_never(self):
        """SC01 behind an origin that would hand over a page for the close: nobody asks."""
        held = {name: _read("fixtures", "spec-1.37", BY_ID["SC01"]["dir"], name)
                for name in BY_ID["SC01"]["files"]}
        identifiers = [i for name in sorted(held) if name.startswith("entry-set-4-")
                       for i in json.loads(held[name])["entries"]]
        first = json.loads(held["entry-set-4-1.json"])
        asked = []

        def answer(url, timeout=30.0, max_bytes=0):
            parsed = urllib.parse.urlparse(url)
            asked.append(parsed.path)
            if parsed.path == "/api/transparency/entries":
                return held["entries.json"], {}
            document = re.match(r"^/api/transparency/commitments/(\d+)$", parsed.path)
            if document:
                return held["commitment-%s.json" % document.group(1)], {}
            if parsed.path == "/api/transparency/entry-sets/3":
                return _read("fixtures", "spec-1.37", BY_ID["SC11"]["dir"], "entry-set-3-1.json"), {}
            if parsed.path == "/api/transparency/entry-sets/4":
                query = urllib.parse.parse_qs(parsed.query)
                after, limit = query.get("after", [None])[0], int(query["limit"][0])
                left = [i for i in identifiers if after is None or i > after]
                body = dict(first, after=after, limit=limit, entries=left[:limit],
                            nextAfter=left[limit - 1] if len(left) > limit else None)
                return json.dumps(body, separators=(",", ":")).encode("ascii"), {}
            raise fetch.classify_status(404, url)

        original = fetch.http_get
        fetch.http_get = answer
        self.addCleanup(setattr, fetch, "http_get", original)
        report = verify_artifacts(load_from_https(ORIGIN))
        self.assertIn("/api/transparency/commitments/3", asked)
        self.assertIn("/api/transparency/entry-sets/4", asked)
        self.assertNotIn("/api/transparency/entry-sets/3", asked)
        self.assertEqual(report.of_kind(Kind.INTEGRITY), [])
        self.assertEqual(said(report.findings).count(SENTENCE), 1)
        self.assertIn("1 close set(s) sealed", report.conformance["C12"].detail)


# ---------------------------------------------------------------------------
# The document, the limits and the version
# ---------------------------------------------------------------------------


class TestTheDocumentAndTheVersion(unittest.TestCase):
    def test_the_version_everywhere(self):
        self.assertEqual(SPEC_VERSION, "1.37")
        self.assertIn("**Version:** 1.37.", _text("SPEC.md")[:400])
        self.assertIn("**This implementation conforms to 1.37**", _text("README.md"))
        notes = _text("IMPLEMENTATION.md")
        self.assertIn("| `fixtures/spec-1.37/` |", notes)
        self.assertIn("tests/test_spec_1_37_sealed_count.py", notes)

    def test_the_specification_says_one_page_is_enough(self):
        spec = " ".join(_text("SPEC.md").split())
        self.assertIn("**One page is enough, whether or not the rest was obtained.**", spec)
        self.assertIn("It repeats no count from a page, and does not say how many identifiers it read", spec)

    def test_the_requirements_did_not_move(self):
        spec = " ".join(_text("SPEC.md").split())
        self.assertEqual(len(CONFORMANCE_ITEMS), 20)
        self.assertIn("1.37 adds none, and gives a close's document a second version", spec)

    def test_limit_14_says_what_the_specification_does(self):
        fourteen = " ".join(LIMITS[13].split())
        for words in (
            "A CLOSE'S DOCUMENT STATES NO COUNT",
            "cannot say how many digital entries were committed, or whether there were any",
            "it says that the count was not shown",
            "nothing published proves it",
            # Without its middle words this is untrue of a set offered for such a close.
            "whole (§9.7) and the entry's document states its digest, it recomputed the digest",
            "may estimate how many entries came with no card",
        ):
            self.assertIn(words, fourteen)
        self.assertNotIn("What the two counts still show", fourteen)

    def test_the_sentence_is_the_approved_one(self):
        self.assertEqual(commitments.COUNT_NOT_SHOWN, SENTENCE)


if __name__ == "__main__":
    unittest.main()
