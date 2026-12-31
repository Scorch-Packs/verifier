# -*- coding: utf-8 -*-
"""A field value is its canonical spelling or it is
refused, and a close's or snapshot's count never sits beside the empty set's
digest unless it is 0.

**The spelling.** Python's ``$`` also matches immediately before ONE trailing line feed,
so every ``re.match`` over a pattern ending ``$`` accepted the canonical value
plus ``"\\n"``. In a commitment document the line feed is an SCJ ``\\n`` escape
inside the string, so the bytes are still their own SCJ serialization and
§6.2f's byte check cannot catch it: a ``rulesContentHash``, a ``prizeArvCents``
and a sealed close's ``entrySetHash`` each reached VERIFIED. In the bare-hex
reader an ODD count of hex digits plus the line feed also passed the even-length
check, and ``bytes.fromhex`` then raised out of the run. The fix is the anchor —
``\\Z`` — at every pattern, and nothing strips or rewrites a value.

**The empty set.** §6.2g hashes the count, ``u64(n)``, so the empty set's digest is
n = 0's alone. A close stating three entries beside that digest contradicts
itself, and the verifier can see so from the document and its entry without
any member — the sealed close's privacy is untouched.

Every directory here is a copy of a ``fixtures/spec-1.14`` vector edited in one
place and rehashed; the vectors themselves are not touched.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import io
import json
import os
import pkgutil
import re
import shutil
import sys
import tempfile
import unittest
from typing import Any, Dict, Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import verifier  # noqa: E402
from verifier import commitment_document as commitments  # noqa: E402
from verifier import entry_set_pages as pages  # noqa: E402
from verifier.__main__ import main, verify_artifacts  # noqa: E402
from verifier.canonical_json import scj_bytes  # noqa: E402
from verifier.chain import SUPPORTED, EntryError, classify_entry, entry_hash, parse_entry  # noqa: E402
from verifier.entry_set import empty_entry_set_hash  # noqa: E402
from verifier.fetch import COMMITMENT_FILE_RE, ENTRY_SET_FILE_RE, load_from_directory  # noqa: E402
from verifier.hashes import HashFormatError, require_bare_hash, require_bare_hex, require_lower_hex  # noqa: E402
from verifier.leaf import LeafError, require_uuid  # noqa: E402
from verifier.report import Kind, Verdict  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
P01 = os.path.join(ROOT, "fixtures", "spec-1.14", "p01-sealed-close-honest-snapshot")
P02 = os.path.join(ROOT, "fixtures", "spec-1.14", "p02-sealed-empty-close")

#: The spellings a canonical value must not be accepted in. The line feed is the
#: one ``$`` let through; the rest are its controls, refused before and after.
VARIANTS = {
    "trailing LF": lambda v: v + "\n",
    "trailing CRLF": lambda v: v + "\r\n",
    "trailing space": lambda v: v + " ",
    "leading space": lambda v: " " + v,
    "leading LF": lambda v: "\n" + v,
    "trailing tab": lambda v: v + "\t",
}


def read(directory: str, name: str) -> bytes:
    with open(os.path.join(directory, name), "rb") as handle:
        return handle.read()


def document(directory: str, seq: int) -> Dict[str, Any]:
    return json.loads(read(directory, "commitment-%d.json" % seq).decode("utf-8"))


def edited_run(base: str, documents: Optional[Dict[int, bytes]] = None,
               entries: Optional[Dict[int, Dict[str, Any]]] = None,
               drop_sets: bool = False) -> str:
    """A copy of ``base`` with each document in ``documents`` committed in its
    entry's slot, each entry in ``entries`` edited, every supported entry's hash
    and its successor's link recomputed — so the run differs in one place only."""
    directory = tempfile.mkdtemp()
    for name in os.listdir(base):
        if not (drop_sets and name.startswith("entry-set-")):
            shutil.copy(os.path.join(base, name), directory)
    payload = json.loads(read(directory, "entries.json").decode("utf-8"))
    rows = payload["entries"]
    for seq, raw in (documents or {}).items():
        with open(os.path.join(directory, "commitment-%d.json" % seq), "wb") as handle:
            handle.write(raw)
        rows[seq - 1]["merkleRoot"] = hashlib.sha256(raw).hexdigest()
    for seq, over in (entries or {}).items():
        rows[seq - 1].update(over)
    prev = None
    for row in rows:
        if row["seq"] > 1:
            row["prevEntryHash"] = prev
        try:
            entry = parse_entry(dict(row))
            if classify_entry(entry).kind == SUPPORTED:
                row["entryHash"] = entry_hash(entry)
        except (EntryError, ValueError):
            pass
        prev = row["entryHash"]
    with open(os.path.join(directory, "entries.json"), "wb") as handle:
        handle.write(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    return directory


class _Runs(unittest.TestCase):
    def run_of(self, directory: str):
        self.addCleanup(shutil.rmtree, directory)
        return verify_artifacts(load_from_directory(directory))

    def integrity_text(self, report) -> str:
        return "\n".join(f.message for f in report.of_kind(Kind.INTEGRITY))


# ---------------------------------------------------------------------------
# The anchor, at every pattern
# ---------------------------------------------------------------------------


def _patterns():
    """Every compiled pattern any module of the package holds at module level."""
    found = []
    for info in pkgutil.iter_modules(verifier.__path__):
        module = importlib.import_module("verifier." + info.name)
        for name, value in vars(module).items():
            if isinstance(value, re.Pattern):
                found.append(("verifier.%s.%s" % (info.name, name), value))
    return found


class TestEveryPatternIsAnchoredAtTheEndOfTheString(unittest.TestCase):
    def test_the_sweep_found_the_patterns_issue_27_names(self):
        """The positive control on the sweep: it sees the patterns it is about."""
        names = {name for name, _ in _patterns()}
        for expected in (
            "verifier.commitment_document._RULES_HASH_RE",
            "verifier.commitment_document._ENTRY_SET_HASH_RE",
            "verifier.commitment_document._DECIMAL_INTEGER_RE",
            "verifier.entry_set_pages.PUBLIC_ENTRY_ID_RE",
            "verifier.entry_set_pages._ENTRY_SET_HASH_RE",
            "verifier.entry_set_pages._UUID_RE",
            "verifier.leaf.UUID_RE",
            "verifier.hashes._LOWER_HEX_RE",
            "verifier.fetch.COMMITMENT_FILE_RE",
            "verifier.fetch.ENTRY_SET_FILE_RE",
        ):
            self.assertIn(expected, names)

    def test_no_pattern_ends_in_a_dollar_anchor(self):
        """``$`` matches before a trailing line feed; ``\\Z`` does not. A new
        pattern written with ``$`` fails here rather than in a reader."""
        for name, pattern in _patterns():
            with self.subTest(pattern=name):
                if isinstance(pattern.pattern, bytes):
                    pattern = re.compile(pattern.pattern.decode("ascii"))
                self.assertFalse(
                    pattern.pattern.endswith("$") and not pattern.pattern.endswith("\\$"),
                    "%s ends in '$', which also matches before a trailing line feed" % name,
                )
                if pattern.pattern.startswith("^"):
                    self.assertTrue(pattern.pattern.endswith("\\Z"), name)


# ---------------------------------------------------------------------------
# Each reader, field by field
# ---------------------------------------------------------------------------


class TestTheCommitmentDocumentFields(unittest.TestCase):
    """§6.2f, §6.2h, §6.2i: the reader itself, before any run."""

    def setUp(self):
        self.open = document(P01, 2)
        self.close = document(P01, 3)
        self.snapshot = document(P01, 4)
        payload = json.loads(read(P01, "entries.json").decode("utf-8"))
        self.entries = {row["seq"]: parse_entry(dict(row)) for row in payload["entries"]}

    def read_open(self, doc):
        return commitments.read_draw_open_document(scj_bytes(doc), "doc")

    def read_set(self, seq, doc):
        return commitments.read_entry_set_document(scj_bytes(doc), self.entries[seq], "doc")

    def test_the_canonical_values_are_still_read_unchanged(self):
        opened = self.read_open(self.open)
        self.assertEqual(opened.rules_content_hash, self.open["rulesContentHash"])
        self.assertEqual(opened.prize_arv_cents, self.open["terms"]["prizeArvCents"])
        for seq, doc in ((3, self.close), (4, self.snapshot)):
            self.assertEqual(self.read_set(seq, doc).entry_set_hash, doc["entrySetHash"])

    def test_a_draw_open_s_rules_hash_and_prize_value_in_any_other_spelling_are_malformed(self):
        for variant, spell in VARIANTS.items():
            for member in ("rulesContentHash", "prizeArvCents"):
                with self.subTest(member=member, variant=variant):
                    doc = json.loads(json.dumps(self.open))
                    holder = doc if member == "rulesContentHash" else doc["terms"]
                    holder[member] = spell(holder[member])
                    raw = scj_bytes(doc)
                    # The defect's precondition: the bytes ARE their own SCJ.
                    self.assertEqual(scj_bytes(json.loads(raw)), raw)
                    with self.assertRaisesRegex(commitments.CommitmentDocumentError, member):
                        commitments.read_draw_open_document(raw, "doc")

    def test_a_close_s_and_a_snapshot_s_entry_set_hash_in_any_other_spelling_are_malformed(self):
        for variant, spell in VARIANTS.items():
            for seq, doc in ((3, self.close), (4, self.snapshot)):
                with self.subTest(seq=seq, variant=variant):
                    edited = dict(doc, entrySetHash=spell(doc["entrySetHash"]))
                    with self.assertRaisesRegex(commitments.CommitmentDocumentError, "entrySetHash"):
                        self.read_set(seq, edited)

    def test_the_prize_description_is_data_and_keeps_its_whitespace(self):
        """The control on over-correction: §6.2f's description is any UTF-8,
        exactly as stored, and a line feed in it is the publisher's text."""
        doc = json.loads(json.dumps(self.open))
        doc["terms"]["prizeDescription"] = " A prize,\nwith a line feed \n"
        self.assertEqual(self.read_open(doc).prize_description, " A prize,\nwith a line feed \n")


class TestTheEntrySetPageFields(unittest.TestCase):
    """§9.7: a page's digest, its identifiers and its cursors."""

    def setUp(self):
        self.raw = read(P01, "entry-set-4-1.json")
        self.page = json.loads(self.raw.decode("utf-8"))

    def test_the_canonical_page_is_still_read(self):
        page = pages.parse_page(self.raw, "page")
        self.assertEqual(page.entry_set_hash, self.page["entrySetHash"])
        self.assertEqual(list(page.entries), self.page["entries"])

    def test_every_canonical_field_with_a_line_feed_appended_is_refused(self):
        identifier = self.page["entries"][0]
        for member, value in (
            ("entrySetHash", self.page["entrySetHash"] + "\n"),
            ("entries", [identifier + "\n"] + self.page["entries"][1:]),
            ("after", identifier + "\n"),
            ("nextAfter", identifier + "\n"),
        ):
            with self.subTest(member=member):
                edited = dict(self.page, **{member: value})
                with self.assertRaises(pages.EntrySetPageError):
                    pages.parse_page(json.dumps(edited).encode("utf-8"), "page")

    def test_an_entry_id_is_never_silently_the_canonical_one(self):
        """``bytes.fromhex`` skips whitespace, so once an id with a line
        feed was the SAME public and sealed identifier as the canonical id."""
        canonical = "0123abcd-0000-4000-8000-00000000000a"
        self.assertRegex(pages.public_entry_id(canonical), r"^[0-9a-f]{64}\Z")
        self.assertRegex(pages.close_entry_id(canonical), r"^[0-9a-f]{64}\Z")
        for construction in (pages.public_entry_id, pages.close_entry_id):
            for variant, spell in VARIANTS.items():
                with self.subTest(construction=construction.__name__, variant=variant):
                    with self.assertRaises(ValueError):
                        construction(spell(canonical))


class TestTheHexAndUuidReaders(unittest.TestCase):
    """§2.1 and §3.1: the shared readers every entry, leaf set and proof uses."""

    def test_canonical_values_are_returned_unchanged(self):
        self.assertEqual(require_bare_hash("ab" * 32, "f"), "ab" * 32)
        self.assertEqual(require_bare_hex("ab" * 16, "salt"), "ab" * 16)
        self.assertEqual(require_lower_hex("", "f"), "")
        uuid = "0123abcd-0000-4000-8000-00000000000a"
        self.assertEqual(require_uuid(uuid, "editionId"), uuid)

    def test_a_line_feed_is_refused_whatever_the_hex_ahead_of_it(self):
        """With 63 hex digits ahead of it the value is 64 characters, so the
        even-length and 32-byte checks both passed once."""
        for value in ("ab" * 32 + "\n", "a" * 63 + "\n", "a" * 31 + "\n"):
            with self.subTest(length=len(value)):
                with self.assertRaises(HashFormatError):
                    require_bare_hash(value, "merkleRoot")
                with self.assertRaises(HashFormatError):
                    require_bare_hex(value, "salt")

    def test_a_uuid_in_any_other_spelling_is_refused(self):
        uuid = "0123abcd-0000-4000-8000-00000000000a"
        for variant, spell in VARIANTS.items():
            with self.subTest(variant=variant):
                with self.assertRaises(LeafError):
                    require_uuid(spell(uuid), "editionId")

    def test_a_saved_file_name_is_its_exact_name(self):
        self.assertEqual(COMMITMENT_FILE_RE.match("commitment-3.json").group(1), "3")
        self.assertEqual(ENTRY_SET_FILE_RE.match("entry-set-4-2.json").groups(), ("4", "2"))
        self.assertIsNone(COMMITMENT_FILE_RE.match("commitment-3.json\n"))
        self.assertIsNone(ENTRY_SET_FILE_RE.match("entry-set-4-2.json\n"))


# ---------------------------------------------------------------------------
# Whole runs, from the 1.14 vectors
# ---------------------------------------------------------------------------


class TestWholeRuns(_Runs):
    def test_the_unedited_vectors_verify(self):
        """The positive control every run below is measured against."""
        for base in (P01, P02):
            with self.subTest(base=os.path.basename(base)):
                self.assertIs(self.run_of(edited_run(base)).verdict(), Verdict.VERIFIED)

    def test_issue_27_a_sealed_close_s_digest_with_a_line_feed_no_longer_verifies(self):
        """The case a review proved reached VERIFIED."""
        close = document(P01, 3)
        close["entrySetHash"] += "\n"
        report = self.run_of(edited_run(P01, {3: scj_bytes(close)}))
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertIn("entrySetHash must be 'sha256:' followed by 64", self.integrity_text(report))

    def test_issue_27_a_draw_open_s_terms_with_a_line_feed_no_longer_verify(self):
        for member in ("rulesContentHash", "prizeArvCents"):
            with self.subTest(member=member):
                opened = document(P01, 2)
                holder = opened if member == "rulesContentHash" else opened["terms"]
                holder[member] += "\n"
                report = self.run_of(edited_run(P01, {2: scj_bytes(opened)}))
                self.assertIs(report.verdict(), Verdict.FAILED)
                self.assertIn(member, self.integrity_text(report))

    def test_issue_27_an_odd_hex_value_with_a_line_feed_is_refused_not_raised(self):
        """Once this raised ``ValueError`` out of ``main``: no verdict."""
        for member in ("merkleRoot", "salt"):
            with self.subTest(member=member):
                directory = edited_run(P01, entries={1: {member: "e" * 63 + "\n"}})
                self.addCleanup(shutil.rmtree, directory, True)
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    code = main(["--dir", directory])
                self.assertEqual(code, 1)
                self.assertIn("VERDICT: FAILED", out.getvalue())

    def test_issue_31_a_close_of_three_entries_stating_the_empty_digest_fails(self):
        close = document(P01, 3)
        self.assertGreater(close["entryCount"], 0)
        close["entrySetHash"] = empty_entry_set_hash("draw_digital_close", 2)
        report = self.run_of(edited_run(P01, {3: scj_bytes(close)}))
        self.assertIs(report.verdict(), Verdict.FAILED)
        self.assertIn("is the digest of the EMPTY set", self.integrity_text(report))
        # Fail closed without reaching for the members: the close's set is still
        # sealed and never requested, and nothing was recomputed.
        self.assertNotIn("recomputed, and it holds", self.integrity_text(report))

    def test_issue_31_an_honest_empty_close_still_verifies(self):
        """P02 is the vector: entryCount 0 beside the empty set's digest."""
        close = document(P02, 3)
        self.assertEqual(close["entryCount"], 0)
        self.assertEqual(close["entrySetHash"], empty_entry_set_hash("draw_digital_close", 2))
        self.assertIs(self.run_of(edited_run(P02)).verdict(), Verdict.VERIFIED)

    def test_issue_31_a_snapshot_stating_the_empty_digest_beside_its_count_fails_at_C11(self):
        """The rule is step 6's, which a snapshot shares. With its set offered
        the verdict was FAILED already (C12); with it withheld it was
        INCOMPLETE, and is now FAILED from the document alone."""
        snapshot = document(P01, 4)
        snapshot["entrySetHash"] = empty_entry_set_hash("draw_snapshot", 2)
        for drop_sets in (False, True):
            with self.subTest(set_offered=not drop_sets):
                report = self.run_of(edited_run(P01, {4: scj_bytes(snapshot)}, drop_sets=drop_sets))
                self.assertIs(report.verdict(), Verdict.FAILED)
                self.assertIn("is the digest of the EMPTY set", self.integrity_text(report))


if __name__ == "__main__":
    unittest.main()
